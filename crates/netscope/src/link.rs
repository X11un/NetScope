//! Network cards ("links" for the kernel) and their counters.

use crate::netlink::{self, Attributes, Error, u16_at, u32_at, u64_at};
use crate::text::escape;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const LINK_HEADER: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_STATS64: u16 = 23;
const IFLA_EXT_MASK: u16 = 29;
/// Any filter other than RTEXT_FILTER_SKIP_STATS keeps the counters.
const RTEXT_FILTER_BRVLAN: u32 = 2;

const ARPHRD_LOOPBACK: u16 = 772;
const IFF_UP: u32 = 1;
const IFF_LOWER_UP: u32 = 1 << 16;
const NAME_MAX: usize = 15;

pub const MAX_LINKS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connected,
    NoSignal,
    Disabled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    /// Already escaped: safe to display.
    pub name: String,
    pub state: State,
    pub loopback: bool,
    /// Bytes since the card was created.
    pub received: u64,
    pub sent: u64,
}

/// What one reading gave. `complete` is false if a card may be missing.
#[derive(Debug, Default)]
pub struct Links {
    pub list: Vec<Link>,
    pub complete: bool,
}

fn decode(payload: &[u8]) -> Result<Link, Error> {
    let hardware = u16_at(payload, 2)?;
    let index = u32_at(payload, 4)?;
    let flags = u32_at(payload, 8)?;
    let mut name = None;
    let mut counters = None;

    for attribute in Attributes(payload.get(LINK_HEADER..).ok_or(Error::Malformed)?) {
        match attribute? {
            (IFLA_IFNAME, value) => {
                let end = value.iter().position(|&byte| byte == 0).unwrap_or(value.len());
                if end == 0 || end > NAME_MAX {
                    return Err(Error::Malformed);
                }
                name = Some(escape(&value[..end]));
            }
            // struct rtnl_link_stats64: packets received and sent, then bytes.
            (IFLA_STATS64, value) => counters = Some((u64_at(value, 16)?, u64_at(value, 24)?)),
            _ => {}
        }
    }
    let (received, sent) = counters.ok_or(Error::Malformed)?;
    Ok(Link {
        index,
        name: name.ok_or(Error::Malformed)?,
        state: match (flags & IFF_UP != 0, flags & IFF_LOWER_UP != 0) {
            (false, _) => State::Disabled,
            (true, false) => State::NoSignal,
            (true, true) => State::Connected,
        },
        loopback: hardware == ARPHRD_LOOPBACK,
        received,
        sent,
    })
}

pub fn read() -> Result<Links, Error> {
    // struct ifinfomsg, all zero, then one attribute. Without IFLA_EXT_MASK the
    // kernel can silently leave out a card that has many alternative names.
    let mut body = [0u8; LINK_HEADER + 8];
    body[LINK_HEADER..][..2].copy_from_slice(&8u16.to_ne_bytes());
    body[LINK_HEADER + 2..][..2].copy_from_slice(&IFLA_EXT_MASK.to_ne_bytes());
    body[LINK_HEADER + 4..].copy_from_slice(&RTEXT_FILTER_BRVLAN.to_ne_bytes());

    let ((list, skipped), consistent) = netlink::dump(
        RTM_GETLINK,
        &body,
        RTM_NEWLINK,
        |(list, skipped): &mut (Vec<Link>, bool), payload| match decode(payload) {
            Ok(link) if list.len() < MAX_LINKS => list.push(link),
            _ => *skipped = true,
        },
    )?;
    Ok(Links { list, complete: consistent && !skipped })
}

/// The cards that are a device, or all but loopback if there is none. Traffic
/// through a bridge or a VPN also goes through one of these.
pub fn real<'a>(links: impl IntoIterator<Item = &'a Link>) -> Vec<&'a Link> {
    let outside: Vec<&Link> = links.into_iter().filter(|link| !link.loopback).collect();
    let device = |link: &&Link| {
        std::path::Path::new("/sys/class/net").join(&link.name).join("device").exists()
    };
    let real: Vec<&Link> = outside.iter().copied().filter(device).collect();
    if real.is_empty() { outside } else { real }
}

/// Bytes that the real cards carried since they exist, received then sent.
pub fn total() -> Option<[u64; 2]> {
    let links = read().ok()?.list;
    let real = real(&links);
    Some([real.iter().map(|link| link.received).sum(), real.iter().map(|link| link.sent).sum()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::attribute;

    fn message(name: &[u8], flags: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; LINK_HEADER];
        bytes[4..8].copy_from_slice(&7u32.to_ne_bytes());
        bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
        bytes.extend(attribute(IFLA_IFNAME, name));
        let stats: Vec<u8> = [1u64, 2, 3000, 4000].iter().flat_map(|n| n.to_ne_bytes()).collect();
        bytes.extend(attribute(IFLA_STATS64, &stats));
        bytes
    }

    #[test]
    fn a_card_is_decoded() {
        let link = decode(&message(b"eno1\0", IFF_UP | IFF_LOWER_UP)).unwrap();
        assert_eq!((link.index, link.name.as_str()), (7, "eno1"));
        assert_eq!((link.received, link.sent), (3000, 4000));
        assert_eq!(link.state, State::Connected);
        assert_eq!(decode(&message(b"a", IFF_UP)).unwrap().state, State::NoSignal);
        assert_eq!(decode(&message(b"a", 0)).unwrap().state, State::Disabled);
    }

    #[test]
    fn a_hostile_name_is_escaped() {
        let link = decode(&message(b"\x1b[2J\0", 0)).unwrap();
        assert_eq!(link.name, "\\x1b[2J");
    }

    #[test]
    fn bad_messages_are_refused() {
        assert!(decode(&message(b"\0", 0)).is_err());
        assert!(decode(&message(b"sixteen-bytes-xx", 0)).is_err());
        let good = message(b"eno1\0", 0);
        for cut in 0..good.len() {
            assert!(decode(&good[..cut]).is_err(), "cut at {cut}");
        }
    }
}
