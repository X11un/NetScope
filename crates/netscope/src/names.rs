//! Names of the addresses, as the service learned them.

use std::collections::HashMap;
use std::net::IpAddr;

use netscope_proto::Named;

#[derive(Default)]
pub struct Names {
    /// Changes with the names.
    pub revision: u64,
    known: HashMap<IpAddr, Vec<String>>,
}

impl Names {
    pub fn update(&mut self, revision: u64, list: Vec<Named>) {
        self.revision = revision;
        self.known = list.into_iter().map(|named| (named.address, named.names)).collect();
    }

    /// The last name first.
    pub fn all(&self, address: IpAddr) -> &[String] {
        self.known.get(&address.to_canonical()).map_or(&[], Vec::as_slice)
    }

    /// The last name, and how many others: several sites can share an address.
    pub fn label(&self, address: IpAddr) -> Option<String> {
        match self.all(address) {
            [] => None,
            [only] => Some(only.clone()),
            [last, others @ ..] => Some(format!("{last} (+{})", others.len())),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn with(address: &str, names: &[&str]) -> Names {
        let names = names.iter().map(ToString::to_string).collect();
        let mut book = Names::default();
        book.update(1, vec![Named { address: address.parse().unwrap(), names }]);
        book
    }

    #[test]
    fn a_shared_address_says_so() {
        let names = with("10.0.0.2", &["a.fr", "b.fr"]);
        let label = |address: &str| names.label(address.parse().unwrap());
        assert_eq!(label("::ffff:10.0.0.2").as_deref(), Some("a.fr (+1)"));
        assert_eq!(label("10.0.0.3"), None);
    }
}
