//! Who waits for others: read in the kernel, only when somebody asks.

use std::io::Read;
use std::net::Ipv6Addr;

use libbpf_rs::{Iter, Link, Object};
use netscope_proto::{MAX_PORTS, PortOwner, Refusal};

use crate::kernel::{Aligned, internal, open};

static OBJECT: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/ports.bpf.o")));

/// `struct owner` of bpf/ports.bpf.c.
const SIZE: usize = 120;

/// Costs nothing between two questions.
pub struct Ports {
    link: Link,
    _object: Object,
}

impl Ports {
    pub fn start() -> Result<Self, Refusal> {
        let object =
            open(OBJECT)?.load().map_err(|error| internal("chargement des ports", error))?;
        let link = object
            .progs_mut()
            .next()
            .ok_or_else(|| internal("programme eBPF absent", "ports"))?
            .attach()
            .map_err(|error| internal("accroche des ports", error))?;
        Ok(Self { link, _object: object })
    }

    pub fn read(&self) -> Result<Vec<PortOwner>, Refusal> {
        let mut bytes = Vec::new();
        Iter::new(&self.link)
            .map_err(|error| internal("lecture des ports", error))?
            .take((SIZE * MAX_PORTS) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| internal("lecture des ports", error))?;
        let owners = bytes.chunks(SIZE).map(decode).collect::<Option<_>>();
        owners.ok_or_else(|| internal("ports", "format inattendu"))
    }
}

/// Up to the first zero. The interface escapes it.
fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn decode(bytes: &[u8]) -> Option<PortOwner> {
    if bytes.len() != SIZE {
        return None;
    }
    let address: [u8; 16] = bytes[16..32].try_into().ok()?;
    Some(PortOwner {
        inode: u64::from_ne_bytes(*bytes.first_chunk()?),
        pid: u32::from_ne_bytes(*bytes[8..].first_chunk()?),
        user: u32::from_ne_bytes(*bytes[12..].first_chunk()?),
        address: Ipv6Addr::from(address).to_canonical(),
        port: u16::from_ne_bytes([bytes[32], bytes[33]]),
        udp: bytes[36] != 0,
        name: text(&bytes[38..54]),
        executable: Some(text(&bytes[54..])).filter(|name| !name.is_empty()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_read_whole_or_refused() {
        let mut bytes = vec![0; SIZE];
        bytes[0] = 9;
        bytes[8] = 7;
        bytes[26..32].copy_from_slice(&[0xff, 0xff, 10, 0, 0, 1]);
        bytes[32..34].copy_from_slice(&22u16.to_ne_bytes());
        bytes[38..42].copy_from_slice(b"sshd");
        bytes[54..62].copy_from_slice(b"sshd-new");
        let owner = decode(&bytes).unwrap();
        assert_eq!((owner.inode, owner.pid, owner.port, owner.udp), (9, 7, 22, false));
        assert_eq!((owner.address, owner.name.as_str()), ([10, 0, 0, 1].into(), "sshd"));
        assert_eq!(owner.executable.as_deref(), Some("sshd-new"));
        assert!(decode(&bytes[1..]).is_none());
    }
}
