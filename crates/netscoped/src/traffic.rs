//! Filters on the packets of one card, in one direction.
//!
//! A new filter means a new program with all the rules, which replaces the old
//! one in a single step: at no time is an accepted rule out of effect. Turning
//! one off only changes a number, so that it cannot depend on loading.

use std::fs;
use std::os::fd::AsFd;
use std::ptr::{self, NonNull};

use libbpf_rs::query::LinkTypeInfo;
use libbpf_rs::{AsRawLibbpf, Link, Object, ProgramMut, Xdp, XdpFlags};
use netscope_proto::{Direction, Mode, Refusal, Rule};
use rustix::net::{AddressFamily, SocketFlags, SocketType, netdevice, socket_with};

use crate::kernel::{Aligned, internal, open, read_u64, write};
use crate::tables::{self, MAX_RULES};

static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/traffic.bpf.o")));

/// Values of `attach_mode`, from linux/if_link.h.
const XDP_ATTACHED_NONE: u8 = 0;
const XDP_ATTACHED_SKB: u8 = 2;
/// ARPHRD_ETHER: Ethernet and Wi-Fi.
const ETHERNET: &str = "1";
/// An end that is always past.
const ENDED: u64 = 1;

/// Where a program is attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    card: i32,
    direction: Direction,
}

impl Place {
    pub fn find(card: &str, direction: Direction) -> Result<Self, Refusal> {
        let socket =
            socket_with(AddressFamily::UNIX, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
                .map_err(|error| internal("socket", error))?;
        let index = netdevice::name_to_index(&socket, card).map_err(|_| Refusal::UnknownCard)?;
        // The name has no slash: Rule::check() refused it.
        let kind = fs::read_to_string(format!("/sys/class/net/{card}/type"))
            .map_err(|_| Refusal::UnknownCard)?;
        if kind.trim() != ETHERNET {
            return Err(Refusal::UnsupportedCard);
        }
        Ok(Self { card: i32::try_from(index).map_err(|_| Refusal::UnknownCard)?, direction })
    }
}

struct Slot {
    id: u64,
    rule: Rule,
    /// Value of the table `ends`: 0 once confirmed.
    end: u64,
    /// Blocked by the programs before this one.
    before: u64,
}

pub struct Traffic {
    /// First field, so that it is detached before its program is freed.
    link: Link,
    object: Object,
    place: Place,
    mode: Option<Mode>,
    /// The position is the number of the rule in the tables.
    slots: Vec<Option<Slot>>,
}

fn slot_key(position: usize) -> [u8; 4] {
    // At most MAX_RULES.
    u32::try_from(position).unwrap_or(u32::MAX).to_ne_bytes()
}

fn program_name(direction: Direction) -> &'static str {
    match direction {
        Direction::In => "arriving",
        Direction::Out => "leaving",
    }
}

/// Loads the program of one direction with these rules, attached nowhere yet.
fn load(direction: Direction, slots: &[Slot]) -> Result<Object, Refusal> {
    if slots.len() > MAX_RULES {
        return Err(Refusal::TooManyFilters);
    }
    let mut object = open(OBJECT)?;
    for mut program in object.progs_mut() {
        let wanted = program.name() == program_name(direction);
        program.set_autoload(wanted);
    }
    let object = object.load().map_err(|error| internal("chargement du filtre eBPF", error))?;
    let tables = tables::build(slots.iter().map(|slot| &slot.rule));
    for (key, rules) in &tables.networks {
        write(&object, "networks", key, &rules.to_ne_bytes())?;
    }
    for (key, rules) in &tables.services {
        write(&object, "services", key, &rules.to_ne_bytes())?;
    }
    let [any_network, any_service] = tables.settings.map(u32::to_ne_bytes);
    write(&object, "settings", &[0; 4], &[any_network, any_service].concat())?;
    for (position, slot) in slots.iter().enumerate() {
        write(&object, "ends", &slot_key(position), &slot.end.to_ne_bytes())?;
    }
    Ok(object)
}

fn program(object: &Object, direction: Direction) -> Result<ProgramMut<'_>, Refusal> {
    object
        .progs_mut()
        .find(|program| program.name() == program_name(direction))
        .ok_or_else(|| internal("programme eBPF absent", program_name(direction)))
}

/// A BPF link: the kernel refuses it if another program is there, and nobody
/// can replace it by accident. Native mode if the driver has it, else generic.
fn attach_arriving(program: &ProgramMut, card: i32) -> Result<(Link, Mode), Refusal> {
    let attach_mode = || {
        Xdp::new(program.as_fd())
            .query(card, XdpFlags::NONE)
            .map(|found| found.attach_mode)
            .map_err(|error| internal("lecture de l'état XDP", error))
    };
    if attach_mode()? != XDP_ATTACHED_NONE {
        return Err(Refusal::CardInUse);
    }
    let link = program.attach_xdp(card).map_err(|error| internal("accroche XDP", error))?;
    let mode = if attach_mode()? == XDP_ATTACHED_SKB { Mode::Generic } else { Mode::Native };
    Ok((link, mode))
}

/// Adds the program to those of others, before them: one that ends the chain
/// would hide this one, which never does.
#[expect(unsafe_code, reason = "libbpf-rs 0.28 has no function for tcx")]
fn attach_leaving(program: &ProgramMut, card: i32) -> Result<Link, Refusal> {
    let options = libbpf_sys::bpf_tcx_opts {
        sz: size_of::<libbpf_sys::bpf_tcx_opts>(),
        flags: libbpf_sys::BPF_F_BEFORE,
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

impl Traffic {
    pub fn start(place: Place, id: u64, rule: &Rule, end: u64) -> Result<Self, Refusal> {
        let slot = Slot { id, rule: rule.clone(), end, before: 0 };
        let object = load(place.direction, std::slice::from_ref(&slot))?;
        let (link, mode) = {
            let program = program(&object, place.direction)?;
            match place.direction {
                Direction::In => {
                    let (link, mode) = attach_arriving(&program, place.card)?;
                    (link, Some(mode))
                }
                Direction::Out => (attach_leaving(&program, place.card)?, None),
            }
        };
        Ok(Self { link, object, place, mode, slots: vec![Some(slot)] })
    }

    pub fn place(&self) -> Place {
        self.place
    }

    pub fn mode(&self) -> Option<Mode> {
        self.mode
    }

    fn position(&self, id: u64) -> Option<usize> {
        self.slots.iter().position(|slot| slot.as_ref().is_some_and(|slot| slot.id == id))
    }

    pub fn has(&self, id: u64) -> bool {
        self.position(id).is_some()
    }

    pub fn add(&mut self, id: u64, rule: &Rule, end: u64) -> Result<(), Refusal> {
        let mut slots: Vec<Slot> = self
            .slots
            .iter()
            .flatten()
            .map(|slot| Slot {
                id: slot.id,
                rule: slot.rule.clone(),
                end: slot.end,
                before: self.blocked(slot.id).unwrap_or(slot.before),
            })
            .collect();
        slots.push(Slot { id, rule: rule.clone(), end, before: 0 });
        let object = load(self.place.direction, &slots)?;
        let program = program(&object, self.place.direction)?;
        self.link
            .update_prog(&program)
            .map_err(|error| internal("remplacement du filtre", error))?;
        self.object = object;
        self.slots = slots.into_iter().map(Some).collect();
        Ok(())
    }

    fn write_end(&self, position: usize, end: u64) -> Result<(), Refusal> {
        write(&self.object, "ends", &slot_key(position), &end.to_ne_bytes())
    }

    pub fn confirm(&mut self, id: u64) -> Result<(), Refusal> {
        let position = self.position(id).ok_or(Refusal::NothingToConfirm)?;
        self.write_end(position, 0)?;
        if let Some(slot) = &mut self.slots[position] {
            slot.end = 0;
        }
        Ok(())
    }

    /// Returns false if all this must be dropped.
    pub fn remove(&mut self, id: u64) -> bool {
        let Some(position) = self.position(id) else { return true };
        let removed = self.write_end(position, ENDED).is_ok();
        self.slots[position] = None;
        removed && self.slots.iter().any(Option::is_some)
    }

    pub fn blocked(&self, id: u64) -> Option<u64> {
        let position = self.position(id)?;
        let before = self.slots[position].as_ref()?.before;
        Some(before + read_u64(&self.object, "dropped", &slot_key(position))?)
    }

    pub fn in_place(&self) -> bool {
        // When the card goes away, the kernel keeps the link but empties it.
        self.link.info().is_ok_and(|info| match info.info {
            LinkTypeInfo::Xdp(xdp) => xdp.ifindex != 0,
            LinkTypeInfo::Tcx(tcx) => tcx.ifindex != 0,
            _ => false,
        })
    }
}
