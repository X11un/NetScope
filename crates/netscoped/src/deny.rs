//! Filters on programs, with the security hooks of the kernel.

use libbpf_rs::{Link, MapCore, Object};
use netscope_proto::{MAX_PATH, Refusal};

use crate::kernel::{Aligned, internal, open, read_u64, table, write};

static OBJECT: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/deny.bpf.o")));

type Key = [u8; MAX_PATH + 1];

pub struct Deny {
    /// First field, so that they are detached before the programs are freed.
    _links: Vec<Link>,
    object: Object,
    programs: Vec<(u64, Key)>,
}

/// `struct program_path` of bpf/process.bpf.h: zeros after the text.
fn key(path: &str) -> Result<Key, Refusal> {
    let mut key = [0; MAX_PATH + 1];
    // One zero at least stays at the end.
    key[..MAX_PATH]
        .get_mut(..path.len())
        .ok_or(Refusal::BadRequest)?
        .copy_from_slice(path.as_bytes());
    Ok(key)
}

/// Without "bpf" in this list, the kernel accepts the programs but never calls
/// them: the filter would do nothing.
fn is_supported() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|list| list.trim().split(',').any(|name| name == "bpf"))
}

impl Deny {
    /// Puts the programs in place, with an empty list: they allow everything.
    pub fn start() -> Result<Self, Refusal> {
        if !is_supported() {
            return Err(Refusal::NoProgramControl);
        }
        let object = open(OBJECT)?
            .load()
            .map_err(|error| internal("chargement du blocage de programmes", error))?;
        let links = object
            .progs_mut()
            .map(|program| program.attach())
            .collect::<Result<_, _>>()
            .map_err(|error| internal("accroche du blocage de programmes", error))?;
        Ok(Self { _links: links, object, programs: Vec::new() })
    }

    pub fn is_empty(&self) -> bool {
        self.programs.is_empty()
    }

    pub fn has(&self, id: u64) -> bool {
        self.key(id).is_some()
    }

    fn key(&self, id: u64) -> Option<&Key> {
        self.programs.iter().find(|(known, _)| *known == id).map(|(_, key)| key)
    }

    pub fn add(&mut self, id: u64, path: &str, end: u64) -> Result<(), Refusal> {
        let key = key(path)?;
        write(&self.object, "denied", &key, &0u64.to_ne_bytes())?;
        write(&self.object, "ends", &key, &end.to_ne_bytes())?;
        self.programs.push((id, key));
        Ok(())
    }

    pub fn confirm(&self, id: u64) -> Result<(), Refusal> {
        let key = self.key(id).ok_or(Refusal::NothingToConfirm)?;
        write(&self.object, "ends", key, &0u64.to_ne_bytes())
    }

    /// Returns false if all this must be dropped.
    pub fn remove(&mut self, id: u64) -> bool {
        let Some(key) = self.key(id) else { return true };
        let removed = table(&self.object, "ends").is_ok_and(|ends| ends.delete(key).is_ok())
            && table(&self.object, "denied").is_ok_and(|denied| denied.delete(key).is_ok());
        self.programs.retain(|(known, _)| *known != id);
        removed && !self.programs.is_empty()
    }

    pub fn blocked(&self, id: u64) -> Option<u64> {
        read_u64(&self.object, "denied", self.key(id)?)
    }
}
