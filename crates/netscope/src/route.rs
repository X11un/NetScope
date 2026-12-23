//! Addresses, routes and name servers of the machine.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use netscope_proto::Network;

use crate::netlink::{self, Attributes, Error, attribute, u16_at, u32_at};

const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// struct ifaddrmsg, struct rtmsg and struct ndmsg.
const ADDRESS_HEADER: usize = 8;
const ROUTE_HEADER: usize = 12;
const NEIGHBOUR_HEADER: usize = 12;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTN_UNICAST: u8 = 1;
/// Blackhole, unreachable, prohibit.
const RTN_REFUSING: std::ops::RangeInclusive<u8> = 6..=8;
pub const MAIN_TABLE: u32 = 254;
/// The addresses of the machine itself, as the kernel lists them.
const LOCAL_TABLE: u32 = 255;

const NDA_DST: u16 = 1;
const NDA_CACHEINFO: u16 = 3;
const NUD_INCOMPLETE: u16 = 0x01;
const NUD_REACHABLE: u16 = 0x02;
const NUD_FAILED: u16 = 0x20;

pub const MAX_ADDRESSES: usize = 4096;
pub const MAX_ROUTES: usize = 1024;

/// A list, and false if something may be missing.
pub type Listed<T> = (Vec<T>, bool);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    Usual,
    /// Changes regularly, for privacy.
    Temporary,
    Deprecated,
    /// Another machine already has it.
    Duplicate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub card: u32,
    pub address: IpAddr,
    pub prefix: u8,
    pub note: Note,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub to: Network,
    /// None if it goes straight to the machines of the network.
    pub gateway: Option<IpAddr>,
    /// None for several cards, or a route that refuses.
    pub card: Option<u32>,
    pub refuses: bool,
    pub several: bool,
    /// The lowest wins between two routes to the same place.
    pub metric: u32,
    pub table: u32,
}

fn address(bytes: &[u8]) -> Result<IpAddr, Error> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Ok(Ipv4Addr::from(v4).into());
    }
    <[u8; 16]>::try_from(bytes).map(|v6| Ipv6Addr::from(v6).into()).map_err(|_| Error::Malformed)
}

/// None for something other than IPv4 and IPv6.
fn unspecified(family: u8) -> Option<IpAddr> {
    match family {
        AF_INET => Some(Ipv4Addr::UNSPECIFIED.into()),
        AF_INET6 => Some(Ipv6Addr::UNSPECIFIED.into()),
        _ => None,
    }
}

fn family(address: IpAddr) -> u8 {
    if address.is_ipv4() { AF_INET } else { AF_INET6 }
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

fn decode_address(payload: &[u8]) -> Result<Option<Address>, Error> {
    let attributes = payload.get(ADDRESS_HEADER..).ok_or(Error::Malformed)?;
    let Some(any) = unspecified(payload[0]) else { return Ok(None) };
    let mut flags = u32::from(payload[2]);
    let (mut own, mut other) = (None, None);
    for item in Attributes(attributes) {
        match item? {
            // On a point-to-point card, IFA_ADDRESS is the other end.
            (IFA_LOCAL, value) => own = Some(address(value)?),
            (IFA_ADDRESS, value) => other = Some(address(value)?),
            (IFA_FLAGS, value) => flags = u32_at(value, 0)?,
            _ => {}
        }
    }
    let address = own.or(other).ok_or(Error::Malformed)?;
    if address.is_ipv4() != any.is_ipv4() {
        return Err(Error::Malformed);
    }
    let note = if flags & IFA_F_DADFAILED != 0 {
        Note::Duplicate
    } else if flags & IFA_F_DEPRECATED != 0 {
        Note::Deprecated
    // For IPv4, the same bit means a second address on the card.
    } else if address.is_ipv6() && flags & IFA_F_TEMPORARY != 0 {
        Note::Temporary
    } else {
        Note::Usual
    };
    Ok(Some(Address { card: u32_at(payload, 4)?, address, prefix: payload[1], note }))
}

fn decode_route(payload: &[u8]) -> Result<Option<Route>, Error> {
    let attributes = payload.get(ROUTE_HEADER..).ok_or(Error::Malformed)?;
    let (prefix, kind) = (payload[1], payload[7]);
    let Some(mut to) = unspecified(payload[0]) else { return Ok(None) };
    let refuses = RTN_REFUSING.contains(&kind);
    let mut table = u32::from(payload[4]);
    let (mut gateway, mut card, mut metric, mut several) = (None, None, 0, false);
    for item in Attributes(attributes) {
        match item? {
            (RTA_DST, value) => to = address(value)?,
            (RTA_OIF, value) => card = Some(u32_at(value, 0)?),
            (RTA_GATEWAY, value) => gateway = Some(address(value)?),
            // A family, then an address: IPv4 through an IPv6 gateway.
            (RTA_VIA, value) => {
                u16_at(value, 0)?;
                gateway = Some(address(&value[2..])?);
            }
            (RTA_PRIORITY, value) => metric = u32_at(value, 0)?,
            (RTA_TABLE, value) => table = u32_at(value, 0)?,
            (RTA_MULTIPATH, _) => several = true,
            _ => {}
        }
    }
    if table == LOCAL_TABLE || !(kind == RTN_UNICAST || refuses) {
        return Ok(None);
    }
    let to = Network::new(to, prefix).map_err(|_| Error::Malformed)?;
    Ok(Some(Route { to, gateway, card, refuses, several, metric, table }))
}

fn list<T>(
    ask: u16,
    header: usize,
    answer: u16,
    limit: usize,
    decode: fn(&[u8]) -> Result<Option<T>, Error>,
) -> Result<Listed<T>, Error> {
    // A header of zeros asks for everything.
    let ((list, skipped), consistent) = netlink::dump(
        ask,
        &vec![0; header],
        answer,
        |(list, skipped): &mut (Vec<T>, bool), payload| match decode(payload) {
            Ok(Some(item)) if list.len() < limit => list.push(item),
            Ok(None) => {}
            _ => *skipped = true,
        },
    )?;
    Ok((list, consistent && !skipped))
}

pub fn addresses() -> Result<Listed<Address>, Error> {
    list(RTM_GETADDR, ADDRESS_HEADER, RTM_NEWADDR, MAX_ADDRESSES, decode_address)
}

/// Without those to the machine itself.
pub fn routes() -> Result<Listed<Route>, Error> {
    list(RTM_GETROUTE, ROUTE_HEADER, RTM_NEWROUTE, MAX_ROUTES, decode_route)
}

/// The card and the gateway that the kernel would really use, whatever the
/// tables and rules. None if there is no way.
pub fn towards(target: IpAddr) -> Result<Option<(u32, Option<IpAddr>)>, Error> {
    let target_bytes = octets(target);
    let mut body = vec![0; ROUTE_HEADER];
    body[0] = family(target);
    body[1] = if target.is_ipv4() { 32 } else { 128 };
    body.extend(attribute(RTA_DST, &target_bytes));
    let mut found = Ok(None);
    let answer = netlink::get(RTM_GETROUTE, &body, RTM_NEWROUTE, &mut |payload| {
        found = decode_route(payload);
    });
    match answer {
        // "Network unreachable" and the like: this is the answer.
        Err(Error::System(_)) => Ok(None),
        Err(error) => Err(error),
        Ok(()) => Ok(found?.and_then(|route| Some((route.card?, route.gateway)))),
    }
}

/// Whether a machine of the local network is there, for an attempt to reach it
/// that began at `start`. None if the kernel cannot tell: it goes on believing
/// in a machine for a while after it left, so an older proof is not one.
pub fn is_present(card: u32, address: IpAddr, start: Instant) -> Option<bool> {
    let mut body = vec![0; NEIGHBOUR_HEADER];
    body[0] = family(address);
    body[4..8].copy_from_slice(&card.to_ne_bytes());
    body.extend(attribute(NDA_DST, &octets(address)));
    let mut found = Err(Error::Malformed);
    netlink::get(RTM_GETNEIGH, &body, RTM_NEWNEIGH, &mut |payload| {
        found = decode_neighbour(payload);
    })
    .ok()?;
    let (state, proof_age) = found.ok()?;
    if state & (NUD_INCOMPLETE | NUD_FAILED) != 0 {
        return Some(false);
    }
    (state & NUD_REACHABLE != 0 && proof_age? < start.elapsed()).then_some(true)
}

/// The state, and how long ago the machine last proved that it is there.
fn decode_neighbour(payload: &[u8]) -> Result<(u16, Option<Duration>), Error> {
    let mut proof_age = None;
    for item in Attributes(payload.get(NEIGHBOUR_HEADER..).ok_or(Error::Malformed)?) {
        // struct nda_cacheinfo starts with it, in hundredths of a second.
        if let (NDA_CACHEINFO, value) = item? {
            proof_age = Some(Duration::from_millis(u64::from(u32_at(value, 0)?) * 10));
        }
    }
    Ok((u16_at(payload, 8)?, proof_age))
}

/// As the C library: three servers at most, and this machine if none is given.
fn parse_servers(text: &str) -> Vec<String> {
    let servers = text.lines().filter_map(|line| {
        let mut words = line.split_ascii_whitespace();
        (words.next() == Some("nameserver")).then(|| words.next()).flatten()
    });
    // Only addresses, with maybe a card: nothing else would work, or is safe.
    let valid = servers.filter(|server| {
        let (address, card) = server.split_once('%').unwrap_or((server, ""));
        address.parse::<IpAddr>().is_ok() && card.bytes().all(|byte| byte.is_ascii_graphic())
    });
    let list: Vec<String> = valid.take(3).map(str::to_owned).collect();
    if list.is_empty() { vec!["127.0.0.1".into()] } else { list }
}

fn servers_in(path: &str) -> Option<Vec<String>> {
    let mut text = Vec::new();
    File::open(path).ok()?.take(64 * 1024).read_to_end(&mut text).ok()?;
    Some(parse_servers(&String::from_utf8_lossy(&text)))
}

/// The servers that programs ask.
pub fn name_servers() -> Vec<String> {
    servers_in("/etc/resolv.conf").unwrap_or_else(|| parse_servers(""))
}

/// When programs ask systemd-resolved, the servers that it asks itself.
pub fn servers_behind(servers: &[String]) -> Option<Vec<String>> {
    let resolved = servers.iter().all(|server| server == "127.0.0.53");
    resolved.then(|| servers_in("/run/systemd/resolve/resolv.conf")).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(header: [u8; 8], attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut bytes = header.to_vec();
        bytes.extend([0; 4]);
        attributes.iter().for_each(|(kind, value)| bytes.extend(attribute(*kind, value)));
        bytes
    }

    #[test]
    fn routes_are_decoded() {
        let bytes = route(
            [AF_INET, 0, 0, 0, 254, 3, 0, RTN_UNICAST],
            &[
                (RTA_GATEWAY, &[192, 0, 2, 1]),
                (RTA_OIF, &2u32.to_ne_bytes()),
                (RTA_PRIORITY, &100u32.to_ne_bytes()),
            ],
        );
        let found = decode_route(&bytes).unwrap().unwrap();
        assert_eq!(found.to.to_string(), "0.0.0.0/0");
        assert_eq!(found.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!((found.card, found.metric, found.table), (Some(2), 100, 254));
        for cut in 0..ROUTE_HEADER {
            assert!(decode_route(&bytes[..cut]).is_err(), "cut at {cut}");
        }

        // IPv4 through an IPv6 gateway, and a large table number.
        let mut via = vec![10, 0];
        via.extend([0xfe; 16]);
        let table = 51820u32.to_ne_bytes();
        let bytes = route([AF_INET, 0, 0, 0, 0, 3, 0, 1], &[(RTA_VIA, &via), (RTA_TABLE, &table)]);
        let found = decode_route(&bytes).unwrap().unwrap();
        assert!(found.gateway.unwrap().is_ipv6() && found.table == 51820);

        for (header, attributes) in [
            ([AF_INET, 33, 0, 0, 254, 3, 0, 1], (RTA_OIF, &[1u8, 0, 0, 0][..])),
            ([AF_INET, 8, 0, 0, 254, 3, 0, 1], (RTA_DST, &[10, 0, 0])),
            ([AF_INET, 8, 0, 0, 254, 3, 0, 1], (RTA_VIA, &[2])),
        ] {
            assert!(decode_route(&route(header, &[attributes])).is_err());
        }
        // Local, broadcast, and another family.
        for header in [
            [AF_INET, 0, 0, 0, 255, 3, 0, 1],
            [AF_INET, 0, 0, 0, 254, 3, 0, 3],
            [28, 0, 0, 0, 254, 3, 0, 1],
        ] {
            assert_eq!(decode_route(&route(header, &[])), Ok(None));
        }
    }

    #[test]
    fn addresses_are_decoded() {
        let mut bytes = vec![AF_INET, 24, 0, 0, 2, 0, 0, 0];
        bytes[4..8].copy_from_slice(&2u32.to_ne_bytes());
        bytes.extend(attribute(IFA_ADDRESS, &[10, 0, 0, 9]));
        bytes.extend(attribute(IFA_LOCAL, &[10, 0, 0, 1]));
        let found = decode_address(&bytes).unwrap().unwrap();
        assert_eq!((found.address, found.prefix), ("10.0.0.1".parse().unwrap(), 24));
        assert_eq!((found.card, found.note), (2, Note::Usual));
        bytes[0] = AF_INET6;
        assert!(decode_address(&bytes).is_err());
        assert!(decode_address(&bytes[..7]).is_err());
    }

    #[test]
    fn the_age_of_a_proof_is_decoded() {
        let mut bytes = vec![0; NEIGHBOUR_HEADER];
        bytes[8] = 2;
        assert_eq!(decode_neighbour(&bytes), Ok((NUD_REACHABLE, None)));
        bytes.extend(attribute(NDA_CACHEINFO, &[150, 0, 0, 0, 9, 9, 9, 9]));
        let age = Some(Duration::from_millis(1500));
        assert_eq!(decode_neighbour(&bytes), Ok((NUD_REACHABLE, age)));
        assert!(decode_neighbour(&bytes[..11]).is_err());
    }

    #[test]
    fn only_real_name_servers_are_kept() {
        let text = "# nameserver 1.1.1.1\nnameserver 192.0.2.1\n nameserver\tfe80::1%eno1 x\n\
                    nameserver \x1b[2J\nnameserver\nnameserver ::1\nnameserver 192.0.2.4\n";
        assert_eq!(parse_servers(text), ["192.0.2.1", "fe80::1%eno1", "::1"]);
        assert_eq!(parse_servers("search home"), ["127.0.0.1"]);
    }
}
