//! Loads the eBPF program and attaches it with XDP.
//!
//! Nothing is pinned: the kernel frees the program, and so stops filtering, as
//! soon as this process ends, whatever the reason.

use std::fmt::Display;
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::time::Duration;

use libbpf_rs::query::LinkTypeInfo;
use libbpf_rs::{Link, MapCore, MapFlags, Object, ObjectBuilder, Xdp, XdpFlags};
use netscope_proto::{Mode, Refusal};
use rustix::net::{AddressFamily, SocketFlags, SocketType, netdevice, socket_with};

use crate::engine::{Attached, Kernel};

/// libbpf reads the ELF headers in place: they must be aligned.
#[repr(C, align(8))]
pub struct Aligned<T: ?Sized>(pub T);

static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/filter.bpf.o")));

/// Values of `attach_mode`, from linux/if_link.h.
const XDP_ATTACHED_NONE: u8 = 0;
const XDP_ATTACHED_SKB: u8 = 2;

/// Logs a failure for the administrator; the client only gets a refusal.
pub fn internal(context: &str, error: impl Display) -> Refusal {
    eprintln!("netscoped : {context} : {error:#}");
    Refusal::Internal
}

/// `struct address` of bpf/filter.bpf.c.
fn key(address: IpAddr) -> [u8; 20] {
    let mut key = [0; 20];
    match address {
        IpAddr::V4(address) => {
            key[..4].copy_from_slice(&4u32.to_ne_bytes());
            key[4..8].copy_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            key[..4].copy_from_slice(&6u32.to_ne_bytes());
            key[4..].copy_from_slice(&address.octets());
        }
    }
    key
}

fn card_index(name: &str) -> Result<i32, Refusal> {
    let socket = socket_with(AddressFamily::UNIX, SocketType::DGRAM, SocketFlags::CLOEXEC, None)
        .map_err(|error| internal("socket", error))?;
    let index = netdevice::name_to_index(&socket, name).map_err(|_| Refusal::UnknownCard)?;
    i32::try_from(index).map_err(|_| Refusal::UnknownCard)
}

pub struct Bpf;

impl Kernel for Bpf {
    type Attached = XdpFilter;

    fn attach(
        &mut self,
        card: &str,
        address: IpAddr,
        trial_end: Duration,
    ) -> Result<XdpFilter, Refusal> {
        let index = card_index(card)?;
        let object = ObjectBuilder::default()
            .open_memory(&OBJECT.0)
            .and_then(libbpf_rs::OpenObject::load)
            .map_err(|error| internal("chargement du programme eBPF", error))?;
        let trial_end = u64::try_from(trial_end.as_nanos())
            .map_err(|error| internal("fin de l'essai", error))?;

        let mut filter = XdpFilter { link: None, object, key: key(address), mode: Mode::Native };
        filter.write("dropped", 0)?;
        filter.write("blocked", trial_end)?;

        let program =
            filter.object.progs_mut().next().ok_or_else(|| internal("objet eBPF", "vide"))?;
        let attach_mode = || {
            Xdp::new(program.as_fd())
                .query(index, XdpFlags::NONE)
                .map(|found| found.attach_mode)
                .map_err(|error| internal("lecture de l'état XDP", error))
        };
        if attach_mode()? != XDP_ATTACHED_NONE {
            return Err(Refusal::CardInUse);
        }
        // A BPF link: the kernel refuses it if another program came meanwhile,
        // and nobody can replace it by accident. Native mode if the driver has
        // it, generic mode otherwise.
        let link = program.attach_xdp(index).map_err(|error| internal("accroche XDP", error))?;
        let mode = if attach_mode()? == XDP_ATTACHED_SKB { Mode::Generic } else { Mode::Native };
        filter.link = Some(link);
        filter.mode = mode;
        Ok(filter)
    }
}

pub struct XdpFilter {
    /// First field, so that it is detached before its program is freed.
    link: Option<Link>,
    object: Object,
    key: [u8; 20],
    mode: Mode,
}

impl XdpFilter {
    fn write(&self, map: &str, value: u64) -> Result<(), Refusal> {
        self.object
            .maps()
            .find(|found| found.name() == map)
            .ok_or_else(|| internal("table eBPF", "absente"))?
            .update(&self.key, &value.to_ne_bytes(), MapFlags::ANY)
            .map_err(|error| internal("écriture d'une table eBPF", error))
    }
}

impl Attached for XdpFilter {
    fn mode(&self) -> Mode {
        self.mode
    }

    fn confirm(&mut self) -> Result<(), Refusal> {
        self.write("blocked", 0)
    }

    fn blocked_packets(&self) -> Option<u64> {
        let map = self.object.maps().find(|map| map.name() == "dropped")?;
        let value = map.lookup(&self.key, MapFlags::ANY).ok()??;
        Some(u64::from_ne_bytes(value.try_into().ok()?))
    }

    fn in_place(&self) -> bool {
        // When the card goes away, the kernel keeps the link but empties it.
        self.link
            .as_ref()
            .and_then(|link| link.info().ok())
            .is_some_and(|info| matches!(info.info, LinkTypeInfo::Xdp(xdp) if xdp.ifindex != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_have_the_layout_of_the_ebpf_program() {
        let v4 = key("10.0.0.2".parse().unwrap());
        assert_eq!((&v4[..4], &v4[4..9]), (&4u32.to_ne_bytes()[..], &[10, 0, 0, 2, 0][..]));
        let v6 = key("fd00::2".parse().unwrap());
        assert_eq!((v6[4], v6[19]), (0xfd, 2));
    }
}
