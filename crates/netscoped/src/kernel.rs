//! Puts the filters in place. Three places, each with its own eBPF program:
//! what arrives on a card, what leaves it, and what programs do.
//!
//! Nothing is pinned: the kernel frees the programs, and so stops filtering, as
//! soon as this process ends, whatever the reason.

use std::fmt::Display;
use std::ptr::{self, NonNull};
use std::time::Duration;

use libbpf_rs::{
    AsRawLibbpf, Link, Map, MapCore, MapFlags, Object, ObjectBuilder, OpenObject, ProgramMut,
};
use netscope_proto::{Mode, Refusal, Rule};

use crate::deny::Deny;
use crate::engine::Kernel;
use crate::traffic::{Place, Traffic};

/// libbpf reads the ELF headers in place: they must be aligned.
#[repr(C, align(8))]
pub struct Aligned<T: ?Sized>(pub T);

/// Logs a failure for the administrator; the client only gets a refusal.
pub fn internal(context: &str, error: impl Display) -> Refusal {
    eprintln!("netscoped : {context} : {error:#}");
    Refusal::Internal
}

pub fn open(object: &'static Aligned<[u8]>) -> Result<OpenObject, Refusal> {
    ObjectBuilder::default()
        .open_memory(&object.0)
        .map_err(|error| internal("lecture d'un programme eBPF", error))
}

pub fn table<'a>(object: &'a Object, name: &str) -> Result<Map<'a>, Refusal> {
    object.maps().find(|map| map.name() == name).ok_or_else(|| internal("table eBPF absente", name))
}

pub fn write(object: &Object, name: &str, key: &[u8], value: &[u8]) -> Result<(), Refusal> {
    table(object, name)?
        .update(key, value, MapFlags::ANY)
        .map_err(|error| internal("écriture d'une table eBPF", error))
}

pub fn read_u64(object: &Object, name: &str, key: &[u8]) -> Option<u64> {
    let value = table(object, name).ok()?.lookup(key, MapFlags::ANY).ok()??;
    Some(u64::from_ne_bytes(value.try_into().ok()?))
}

/// Adds the program to those of others on this card, at the place that `flags`
/// tells.
#[expect(unsafe_code, reason = "libbpf-rs 0.28 has no function for tcx")]
pub fn attach_tcx(program: &ProgramMut, card: i32, flags: u32) -> Result<Link, Refusal> {
    let options = libbpf_sys::bpf_tcx_opts {
        sz: size_of::<libbpf_sys::bpf_tcx_opts>(),
        flags,
        ..Default::default()
    };
    // SAFETY: the program is loaded and lives during the call, and the options
    // are complete, with their size. libbpf keeps neither pointer.
    let link = unsafe {
        libbpf_sys::bpf_program__attach_tcx(
            program.as_libbpf_object().as_ptr(),
            card,
            ptr::from_ref(&options),
        )
    };
    // On failure, libbpf 1.x returns null and sets errno.
    let link = NonNull::new(link)
        .ok_or_else(|| internal("accroche tcx", std::io::Error::last_os_error()))?;
    // SAFETY: a link that libbpf just created, which nobody else owns.
    Ok(unsafe { Link::from_ptr(link) })
}

/// The value of the table `ends`.
pub fn nanoseconds(end: Duration) -> Result<u64, Refusal> {
    u64::try_from(end.as_nanos()).map_err(|error| internal("fin de l'essai", error))
}

#[derive(Default)]
pub struct Bpf {
    /// At most two for each card.
    traffic: Vec<Traffic>,
    deny: Option<Deny>,
}

impl Kernel for Bpf {
    fn enable(
        &mut self,
        id: u64,
        rule: &Rule,
        trial_end: Duration,
    ) -> Result<Option<Mode>, Refusal> {
        let trial_end = nanoseconds(trial_end)?;
        let place = match rule {
            Rule::Traffic { direction, card, .. } => Place::find(card, *direction)?,
            Rule::Program { path } => {
                let mut deny = match self.deny.take() {
                    Some(deny) => deny,
                    None => Deny::start()?,
                };
                let added = deny.add(id, path, trial_end);
                // Not kept if it is there for nothing.
                self.deny = (!deny.is_empty()).then_some(deny);
                added?;
                return Ok(None);
            }
        };
        self.traffic.retain(Traffic::in_place);
        match self.traffic.iter_mut().find(|traffic| traffic.place() == place) {
            Some(traffic) => {
                traffic.add(id, rule, trial_end)?;
                Ok(traffic.mode())
            }
            None => {
                let traffic = Traffic::start(place, id, rule, trial_end)?;
                let mode = traffic.mode();
                self.traffic.push(traffic);
                Ok(mode)
            }
        }
    }

    fn confirm(&mut self, id: u64) -> Result<(), Refusal> {
        if let Some(traffic) = self.traffic.iter_mut().find(|traffic| traffic.has(id)) {
            return traffic.confirm(id);
        }
        match &self.deny {
            Some(deny) if deny.has(id) => deny.confirm(id),
            _ => Err(Refusal::NothingToConfirm),
        }
    }

    fn disable(&mut self, id: u64) {
        // Without any filter left, or if the kernel refuses the change, the
        // whole program goes.
        self.traffic.retain_mut(|traffic| !traffic.has(id) || traffic.remove(id));
        if self.deny.as_mut().is_some_and(|deny| deny.has(id) && !deny.remove(id)) {
            self.deny = None;
        }
    }

    fn blocked(&self, id: u64) -> Option<u64> {
        match self.traffic.iter().find(|traffic| traffic.has(id)) {
            Some(traffic) => traffic.blocked(id),
            None => self.deny.as_ref()?.blocked(id),
        }
    }

    fn in_place(&self, id: u64) -> bool {
        self.traffic.iter().any(|traffic| traffic.has(id) && traffic.in_place())
            || self.deny.as_ref().is_some_and(|deny| deny.has(id))
    }
}
