//! What a filter blocks.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Longest path of a program, as the kernel compares it.
pub const MAX_PATH: usize = 255;
const MAX_CARD: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    /// Packets of one card. What is absent accepts everything.
    Traffic {
        direction: Direction,
        card: String,
        /// The other machine.
        network: Option<Network>,
        protocol: Option<Kind>,
        /// Where the packet goes: a port of this machine when it arrives, of
        /// the other one when it leaves. Without protocol: TCP and UDP.
        port: Option<u16>,
    },
    /// All the network of the program at this path, except loopback.
    Program { path: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    In,
    Out,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Tcp,
    Udp,
    /// Echo requests and replies only: networks need the rest of ICMP.
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleError {
    BadCard,
    BadPort,
    BadPath,
}

/// Whether the kernel could give this name to a card.
pub fn is_card_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CARD
        && !name.bytes().any(|byte| byte == 0 || byte == b'/')
}

impl Rule {
    /// The checks that the types do not make. The service relies on them.
    pub fn check(&self) -> Result<(), RuleError> {
        match self {
            Self::Traffic { card, .. } if !is_card_name(card) => Err(RuleError::BadCard),
            Self::Traffic { port: Some(0), .. }
            | Self::Traffic { port: Some(_), protocol: Some(Kind::Ping), .. } => {
                Err(RuleError::BadPort)
            }
            Self::Program { path }
                if !path.starts_with('/') || path.len() > MAX_PATH || path.contains('\0') =>
            {
                Err(RuleError::BadPath)
            }
            _ => Ok(()),
        }
    }
}

/// An address and how many of its bits count. The other bits are zero, so that
/// two equal networks are written the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadNetwork;

impl Network {
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, BadNetwork> {
        // ::ffff:10.0.0.2 travels as IPv4.
        let (address, prefix) = match (address, address.to_canonical()) {
            (IpAddr::V6(_), v4 @ IpAddr::V4(_)) if prefix >= 96 => (v4, prefix - 96),
            _ => (address, prefix),
        };
        let address = match address {
            IpAddr::V4(address) => {
                let hidden = 32u32.checked_sub(prefix.into()).ok_or(BadNetwork)?;
                let mask = u32::MAX.checked_shl(hidden).unwrap_or(0);
                Ipv4Addr::from_bits(address.to_bits() & mask).into()
            }
            IpAddr::V6(address) => {
                let hidden = 128u32.checked_sub(prefix.into()).ok_or(BadNetwork)?;
                let mask = u128::MAX.checked_shl(hidden).unwrap_or(0);
                Ipv6Addr::from_bits(address.to_bits() & mask).into()
            }
        };
        Ok(Self { address, prefix })
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, other: &Self) -> bool {
        other.prefix >= self.prefix
            && Self::new(other.address, self.prefix).is_ok_and(|network| network == *self)
    }
}

impl FromStr for Network {
    type Err = BadNetwork;

    /// "10.0.0.2" or "10.0.0.0/8".
    fn from_str(text: &str) -> Result<Self, BadNetwork> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse().map_err(|_| BadNetwork)?)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| BadNetwork)?;
        let whole = if address.is_ipv4() { 32 } else { 128 };
        Self::new(address, prefix.unwrap_or(whole))
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = if self.address.is_ipv4() { 32 } else { 128 };
        write!(f, "{}", self.address)?;
        if self.prefix == whole { Ok(()) } else { write!(f, "/{}", self.prefix) }
    }
}

impl fmt::Display for BadNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an address or a network")
    }
}

impl TryFrom<String> for Network {
    type Error = BadNetwork;

    fn try_from(text: String) -> Result<Self, BadNetwork> {
        text.parse()
    }
}

impl From<Network> for String {
    fn from(network: Network) -> Self {
        network.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(text: &str) -> Network {
        text.parse().unwrap()
    }

    #[test]
    fn networks_are_read_and_normalized() {
        for (text, shown) in [
            ("10.1.2.3", "10.1.2.3"),
            ("10.1.2.3/32", "10.1.2.3"),
            ("10.1.2.3/8", "10.0.0.0/8"),
            ("10.1.2.3/0", "0.0.0.0/0"),
            ("2001:db8::1/32", "2001:db8::/32"),
            ("::ffff:10.1.2.3", "10.1.2.3"),
            ("::ffff:10.1.2.3/104", "10.0.0.0/8"),
            ("::/0", "::/0"),
        ] {
            assert_eq!(network(text).to_string(), shown);
        }
        for bad in ["", "10.0.0", "10.0.0.0/33", "::/129", "10.0.0.0/-1", "10.0.0.0/8/8", "a/8"] {
            assert!(bad.parse::<Network>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_network_contains_the_smaller_ones_of_its_family() {
        assert!(network("10.0.0.0/8").contains(&network("10.2.0.0/16")));
        assert!(network("10.0.0.0/8").contains(&network("10.0.0.0/8")));
        assert!(!network("10.2.0.0/16").contains(&network("10.0.0.0/8")));
        assert!(!network("0.0.0.0/0").contains(&network("::1")));
        assert!(!network("::/0").contains(&network("10.0.0.1")));
    }

    #[test]
    fn senseless_rules_are_refused() {
        let traffic = |card: &str, protocol, port| Rule::Traffic {
            direction: Direction::In,
            card: card.into(),
            network: None,
            protocol,
            port,
        };
        assert_eq!(traffic("eno1", Some(Kind::Tcp), Some(22)).check(), Ok(()));
        assert_eq!(traffic("../eno1", None, None).check(), Err(RuleError::BadCard));
        assert_eq!(traffic("sixteen-bytes-xx", None, None).check(), Err(RuleError::BadCard));
        assert_eq!(traffic("a", Some(Kind::Ping), Some(1)).check(), Err(RuleError::BadPort));
        assert_eq!(traffic("a", None, Some(0)).check(), Err(RuleError::BadPort));
        for (path, good) in [("/usr/bin/curl", true), ("curl", false), ("", false)] {
            assert_eq!(Rule::Program { path: path.into() }.check().is_ok(), good);
        }
        let long = format!("/{}", "a".repeat(MAX_PATH));
        assert_eq!(Rule::Program { path: long }.check(), Err(RuleError::BadPath));
    }
}
