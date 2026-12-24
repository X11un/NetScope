//! The ports open on this machine. The kernel lists them for anyone; the
//! service adds which program holds each one.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netscope_proto::{FIRST_HUMAN, MAX_PORTS, PortOwner};

use crate::programs::{Identity, Owner};
use crate::service::{Failure, ask_ports};
use crate::text::escape;

/// Enough for tens of thousands of sockets. Those that listen come first.
const LONGEST_TABLE: u64 = 4 * 1024 * 1024;
/// Most sockets shown.
const MAX_SOCKETS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Socket {
    udp: bool,
    address: IpAddr,
    port: u16,
    inode: u64,
}

/// From where a port can be reached, the widest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    Everywhere,
    /// Through this address only.
    Address(IpAddr),
    Machine,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub reach: Reach,
    pub udp: bool,
    pub port: u16,
    /// The system chose it, for a short time: often a program that asks.
    pub temporary: bool,
    pub program: Option<Identity>,
    /// Of the file it runs. Only known for the programs of this user.
    pub path: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub processes: Vec<u32>,
}

pub struct Report {
    pub ports: Vec<Port>,
    /// Why programs are missing.
    pub failure: Option<Failure>,
    /// Whether the service could name every holder.
    pub all_named: bool,
    pub complete: bool,
}

/// "0100007F:0277": each group of four bytes is a number of this machine.
fn end(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |at: usize| {
        u32::from_str_radix(address.get(at * 8..at * 8 + 8)?, 16).ok().map(u32::to_ne_bytes)
    };
    let address = match address.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0; 16];
            for (i, part) in bytes.chunks_mut(4).enumerate() {
                part.copy_from_slice(&word(i)?);
            }
            Ipv6Addr::from(bytes).to_canonical()
        }
        _ => return None,
    };
    Some((address, port))
}

/// The sockets of a table of /proc/net that wait for others.
fn waiting(table: &str, udp: bool) -> impl Iterator<Item = Socket> {
    let wanted = if udp { "07" } else { "0A" };
    table.lines().skip(1).filter_map(move |line| {
        let words: Vec<&str> = line.split_ascii_whitespace().take(10).collect();
        let &[_, local, _, state, .., inode] = words.as_slice() else { return None };
        let (address, port) = end(local)?;
        (state == wanted && port != 0 && words.len() == 10).then_some(Socket {
            udp,
            address,
            port,
            inode: inode.parse().ok()?,
        })
    })
}

fn sockets() -> io::Result<(Vec<Socket>, bool)> {
    let mut found = Vec::new();
    let mut complete = true;
    for (name, udp) in [("tcp", false), ("tcp6", false), ("udp", true), ("udp6", true)] {
        let mut table = String::new();
        match File::open(format!("/proc/net/{name}")) {
            Ok(file) => _ = file.take(LONGEST_TABLE).read_to_string(&mut table)?,
            // Without IPv6.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // Among TCP, only connections come after.
        complete &= !udp || (table.len() as u64) < LONGEST_TABLE;
        found.extend(waiting(&table, udp));
    }
    complete &= found.len() <= MAX_SOCKETS;
    found.truncate(MAX_SOCKETS);
    Ok((found, complete))
}

/// The first and the last port that the system chooses by itself.
fn temporary_ports() -> (u16, u16) {
    let read = || {
        let text = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?;
        let mut numbers = text.split_whitespace().map(str::parse);
        Some((numbers.next()?.ok()?, numbers.next()?.ok()?))
    };
    read().unwrap_or((32768, 60999))
}

fn reach(address: IpAddr) -> Reach {
    if address.is_loopback() {
        Reach::Machine
    } else if address.is_unspecified() {
        Reach::Everywhere
    } else {
        Reach::Address(address)
    }
}

fn identity(owner: &PortOwner) -> Identity {
    Identity {
        name: escape(owner.name.as_bytes()),
        executable: owner.executable.as_ref().map(|file| escape(file.as_bytes())),
        owner: match owner.executable {
            None => Owner::Kernel,
            Some(_) if owner.user < FIRST_HUMAN => Owner::System,
            Some(_) => Owner::User,
        },
    }
}

/// The kernel tells it for the processes of the same user only.
fn path(process: u32) -> Option<String> {
    let path = std::fs::read_link(format!("/proc/{process}/exe")).ok()?;
    Some(escape(path.as_os_str().as_encoded_bytes()))
}

/// Sockets of one program, on one port, with the same reach are one line.
fn group(sockets: &[Socket], owners: &[PortOwner], temporary: (u16, u16)) -> Vec<Port> {
    let mut by_inode: HashMap<u64, Vec<&PortOwner>> = HashMap::new();
    let mut by_place: HashMap<(IpAddr, u16), Vec<&PortOwner>> = HashMap::new();
    for owner in owners {
        by_inode.entry(owner.inode).or_default().push(owner);
        if !owner.udp {
            by_place.entry((owner.address, owner.port)).or_default().push(owner);
        }
    }
    let mut ports: BTreeMap<_, Port> = BTreeMap::new();
    for socket in sockets {
        // MPTCP has a second socket, that no process holds, on the same port.
        // In UDP, several programs share a port: the place would name a wrong one.
        let place = (socket.address, socket.port);
        let same_place = || if socket.udp { None } else { by_place.get(&place) };
        let holders = by_inode.get(&socket.inode).or_else(same_place);
        let holders = holders.map_or(&[][..], Vec::as_slice);
        let program = holders.first().map(|owner| identity(owner));
        let reach = reach(socket.address);
        let key = (reach, socket.udp, socket.port, program.clone());
        let port = ports.entry(key).or_insert_with(|| Port {
            reach,
            udp: socket.udp,
            port: socket.port,
            temporary: socket.udp && (temporary.0..=temporary.1).contains(&socket.port),
            program,
            path: None,
            addresses: Vec::new(),
            processes: Vec::new(),
        });
        port.addresses.push(socket.address);
        port.processes.extend(holders.iter().map(|owner| owner.pid));
    }
    let mut ports: Vec<Port> = ports.into_values().collect();
    for port in &mut ports {
        port.addresses.sort_unstable();
        port.addresses.dedup();
        port.processes.sort_unstable();
        port.processes.dedup();
    }
    // What matters less comes last.
    ports.sort_by_key(|port| (port.reach == Reach::Machine, port.temporary));
    ports
}

/// Slow: for another thread.
pub fn read() -> io::Result<Report> {
    let (sockets, complete) = sockets()?;
    let (owners, failure) = match ask_ports() {
        Ok(owners) => (owners, None),
        Err(failure) => (Vec::new(), Some(failure)),
    };
    let mut ports = group(&sockets, &owners, temporary_ports());
    for port in &mut ports {
        port.path = port.processes.first().and_then(|&process| path(process));
    }
    Ok(Report { ports, failure, all_named: owners.len() < MAX_PORTS, complete })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr\n\
        \x20  0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 26731 1 0\n\
        \x20  1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 5 1 0\n\
        \x20  2: 0101A8C0:0016 0201A8C0:C001 01 00000000:00000000 00:00000000 00000000 0 0 6 1 0\n\
        \x20  3: 0101A8C0 00000000:0000 0A broken\n";
    const TCP6: &str = "header\n\
        0: 00000000000000000000000000000000:0016 00:0000 0A 0:0 0:0 0 0 0 7 1 0\n\
        1: 000080FE00000000FF005450B4B3B2B1:0050 00:0000 0A 0:0 0:0 0 0 0 0 1 0\n";
    const UDP: &str = "header\n 9: 00000000:A3F7 00000000:0000 07 0:0 0:0 0 1000 0 8 2 0 0\n";

    pub fn owner(inode: u64, name: &str, address: &str, port: u16) -> PortOwner {
        PortOwner {
            inode,
            pid: 100 + u32::from(port),
            user: 0,
            address: address.parse().unwrap(),
            port,
            udp: false,
            name: name.into(),
            executable: Some(name.into()),
        }
    }

    pub fn ports() -> Vec<Port> {
        let mut sockets: Vec<Socket> = waiting(TCP, false).collect();
        sockets.extend(waiting(TCP6, false));
        sockets.extend(waiting(UDP, true));
        let owners = [
            owner(5, "sshd", "0.0.0.0", 22),
            owner(7, "sshd", "::", 22),
            // MPTCP: another number for the same place.
            owner(99, "we\x1bb", "fe80::5054:ff:b1b2:b3b4", 80),
        ];
        group(&sockets, &owners, (32768, 60999))
    }

    #[test]
    fn ports_are_read_grouped_and_sorted() {
        let ports = ports();
        let name = |port: &Port| port.program.as_ref().map(Identity::label);
        let lines: Vec<_> = ports.iter().map(|port| (port.port, port.udp, name(port))).collect();
        assert_eq!(
            lines,
            [
                (22, false, Some("sshd".into())),
                (80, false, Some("we\\x1bb".into())),
                (0xa3f7, true, None),
                (0x277, false, None),
            ]
        );
        assert_eq!((ports[0].reach, ports[0].addresses.len()), (Reach::Everywhere, 2));
        assert_eq!(ports[0].processes, [122]);
        assert_eq!(ports[1].reach, reach("fe80::5054:ff:b1b2:b3b4".parse().unwrap()));
        assert!(ports[2].temporary && ports[3].reach == Reach::Machine);
    }

    #[test]
    fn a_shared_udp_port_is_not_given_to_another_program() {
        let sockets: Vec<Socket> = waiting(UDP, true).collect();
        let mut other = owner(9, "avahi", "0.0.0.0", 0xa3f7);
        other.udp = true;
        assert_eq!(group(&sockets, &[other.clone()], (1, 2))[0].program, None);
        other.inode = 8;
        assert!(group(&sockets, &[other], (1, 2))[0].program.is_some());
    }

    #[test]
    fn the_tables_of_this_machine_are_understood() {
        // Only the reading: what is open here is not known.
        assert!(sockets().unwrap().1);
    }
}
