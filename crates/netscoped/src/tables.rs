//! Turns rules into the tables of bpf/traffic.bpf.c, one bit for each rule.

use std::collections::BTreeMap;
use std::net::IpAddr;

use netscope_proto::{Kind, Network, Rule};

pub const MAX_RULES: usize = 32;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tables {
    /// `struct network`, and the rules that accept it.
    pub networks: BTreeMap<[u8; 24], u32>,
    /// `struct service`, and the rules that accept it.
    pub services: BTreeMap<[u8; 4], u32>,
    /// `struct settings`: rules without address, then without service.
    pub settings: [u32; 2],
}

fn network_key(network: Network) -> [u8; 24] {
    let mut key = [0; 24];
    key[..4].copy_from_slice(&(8 + u32::from(network.prefix())).to_ne_bytes());
    match network.address() {
        IpAddr::V4(address) => {
            key[4] = 4;
            key[5..9].copy_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            key[4] = 6;
            key[5..21].copy_from_slice(&address.octets());
        }
    }
    key
}

fn service_key(protocol: u8, port: u16) -> [u8; 4] {
    let [low, high] = port.to_ne_bytes();
    [low, high, protocol, 0]
}

/// The bit of a rule is its position. Only rules on traffic have a meaning.
pub fn build<'a>(rules: impl Iterator<Item = &'a Rule>) -> Tables {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const PING: u8 = 1;
    let mut tables = Tables::default();
    let mut networks: Vec<(Network, u32)> = Vec::new();
    for (position, rule) in rules.enumerate().take(MAX_RULES) {
        let bit = 1u32 << position;
        let Rule::Traffic { network, protocol, port, .. } = rule else { continue };
        match network {
            Some(network) => networks.push((*network, bit)),
            None => tables.settings[0] |= bit,
        }
        let protocols: &[u8] = match (protocol, port) {
            (None, None) => {
                tables.settings[1] |= bit;
                &[]
            }
            (None, Some(_)) => &[TCP, UDP],
            (Some(Kind::Tcp), _) => &[TCP],
            (Some(Kind::Udp), _) => &[UDP],
            (Some(Kind::Ping), _) => &[PING],
        };
        for protocol in protocols {
            *tables.services.entry(service_key(*protocol, port.unwrap_or(0))).or_default() |= bit;
        }
    }
    // The kernel only finds the smallest network that contains an address: its
    // entry must also hold the rules of the larger ones.
    for (network, _) in &networks {
        let accepted = networks
            .iter()
            .filter(|(larger, _)| larger.contains(network))
            .fold(0, |bits, (_, bit)| bits | bit);
        tables.networks.insert(network_key(*network), accepted);
    }
    tables
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscope_proto::Direction;

    fn rule(network: &str, protocol: Option<Kind>, port: Option<u16>) -> Rule {
        Rule::Traffic {
            direction: Direction::In,
            card: "a".into(),
            network: (!network.is_empty()).then(|| network.parse().unwrap()),
            protocol,
            port,
        }
    }

    #[test]
    fn keys_have_the_layout_of_the_ebpf_program() {
        let key = network_key("10.2.0.0/16".parse().unwrap());
        assert_eq!((&key[..4], &key[4..9]), (&24u32.to_ne_bytes()[..], &[4, 10, 2, 0, 0][..]));
        let key = network_key("fd00::2".parse().unwrap());
        assert_eq!((&key[..4], key[4], key[5], key[20]), (&136u32.to_ne_bytes()[..], 6, 0xfd, 2));
        assert_eq!(service_key(6, 22), [22, 0, 6, 0]);
    }

    #[test]
    fn a_small_network_keeps_the_rules_of_the_larger_ones() {
        let rules = [
            rule("10.0.0.0/8", None, None),
            rule("10.2.0.0/16", Some(Kind::Tcp), None),
            rule("10.2.3.4", None, Some(53)),
            rule("::/0", None, None),
            rule("", Some(Kind::Ping), None),
        ];
        let tables = build(rules.iter());
        let bits = |network: &str| tables.networks[&network_key(network.parse().unwrap())];
        assert_eq!(bits("10.0.0.0/8"), 0b00001);
        assert_eq!(bits("10.2.0.0/16"), 0b00011);
        assert_eq!(bits("10.2.3.4"), 0b00111);
        assert_eq!(bits("::/0"), 0b01000);
        assert_eq!(tables.settings, [0b10000, 0b01001]);
        let services = BTreeMap::from([
            (service_key(6, 0), 0b00010),
            (service_key(6, 53), 0b00100),
            (service_key(17, 53), 0b00100),
            (service_key(1, 0), 0b10000),
        ]);
        assert_eq!(tables.services, services);
    }
}
