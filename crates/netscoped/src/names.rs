//! Names of the addresses, learned from what passes: nobody is asked, and
//! nothing goes to the disk.
//!
//! Every byte comes from the network. A name is what somebody said, not a
//! proof: it is only shown.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::time::Duration;

use libbpf_rs::{Link, Object, RingBuffer, RingBufferBuilder};
use netscope_proto::{MAX_NAMED, MAX_NAMES, Named, Names, Refusal};

use crate::kernel::{Aligned, internal, open, table};

static OBJECT: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/names.bpf.o")));

const CGROUP: &str = "/sys/fs/cgroup";
/// Before `bytes` in `struct packet` of bpf/names.bpf.c.
const HEADER: usize = 8;
const LONGEST_NAME: usize = 253;
/// Between two readings, when nobody asks.
const PERIOD: Duration = Duration::from_secs(1);

pub struct Watcher {
    /// First field, so that they are detached before the programs are freed.
    _links: Vec<Link>,
    buffer: RingBuffer<'static>,
    book: Rc<RefCell<Book>>,
    _object: Object,
    next: Duration,
}

impl Watcher {
    pub fn start(now: Duration) -> Result<Self, Refusal> {
        let object =
            open(OBJECT)?.load().map_err(|error| internal("chargement des noms", error))?;
        // A service started again must not give a number already seen.
        let revision = u64::try_from(now.as_nanos()).unwrap_or(1);
        let book = Rc::new(RefCell::new(Book { revision, ..Book::default() }));
        let learn = {
            let book = Rc::clone(&book);
            move |packet: &[u8]| {
                let size = packet.first_chunk().map_or(0, |size| u32::from_ne_bytes(*size));
                let bytes = packet.get(HEADER..).unwrap_or_default();
                let size = usize::try_from(size).unwrap_or(0).min(bytes.len());
                if let Some((name, addresses)) = read(&bytes[..size]) {
                    let mut book = book.borrow_mut();
                    addresses.into_iter().for_each(|address| book.learn(address, &name));
                }
                0
            }
        };
        let buffer = {
            let packets = table(&object, "packets")?;
            let mut builder = RingBufferBuilder::new();
            builder.add(&packets, learn).map_err(|error| internal("lecture des noms", error))?;
            builder.build().map_err(|error| internal("lecture des noms", error))?
        };
        let cgroup = File::open(CGROUP).map_err(|error| internal(CGROUP, error))?;
        // libbpf creates links: they add up with the programs of others.
        let links = object
            .progs_mut()
            .map(|program| program.attach_cgroup(cgroup.as_raw_fd()))
            .collect::<Result<_, _>>()
            .map_err(|error| internal("accroche des noms", error))?;
        Ok(Self { _links: links, buffer, book, _object: object, next: now + PERIOD })
    }

    pub fn wake(&self) -> Duration {
        self.next
    }

    pub fn refresh(&mut self, now: Duration) {
        if now >= self.next {
            self.next = now + PERIOD;
            self.read();
        }
    }

    fn read(&self) {
        // Bounded, even if packets come faster than they are read.
        const AT_ONCE: usize = 2048;
        self.buffer.consume_raw_n(AT_ONCE);
    }

    /// `known` is the revision that the client has already.
    pub fn answer(&self, known: u64) -> Names {
        self.read();
        self.book.borrow().answer(known)
    }
}

struct Entry {
    /// The last one first.
    names: Vec<String>,
    used: u64,
}

#[derive(Default)]
struct Book {
    entries: HashMap<IpAddr, Entry>,
    /// Grows at each change.
    revision: u64,
    /// Grows at each use, to know the oldest ones.
    uses: u64,
}

impl Book {
    fn learn(&mut self, address: IpAddr, name: &str) {
        // Some blocking lists answer with these: they say nothing.
        if address.is_loopback() || address.is_unspecified() {
            return;
        }
        self.uses += 1;
        let entry = self
            .entries
            .entry(address.to_canonical())
            .or_insert_with(|| Entry { names: Vec::new(), used: 0 });
        entry.used = self.uses;
        if entry.names.first().is_some_and(|first| first == name) {
            return;
        }
        entry.names.retain(|known| known != name);
        entry.names.insert(0, name.to_owned());
        entry.names.truncate(MAX_NAMES);
        self.revision += 1;
        if self.entries.len() > MAX_NAMED {
            // A quarter at once: sorting for each new address would be slow.
            let mut uses: Vec<u64> = self.entries.values().map(|entry| entry.used).collect();
            uses.sort_unstable();
            let limit = uses[MAX_NAMED / 4];
            self.entries.retain(|_, entry| entry.used > limit);
        }
    }

    fn answer(&self, known: u64) -> Names {
        let list = (known != self.revision).then(|| {
            let named = |(address, entry): (&IpAddr, &Entry)| Named {
                address: *address,
                names: entry.names.clone(),
            };
            self.entries.iter().map(named).collect()
        });
        Names { revision: self.revision, list }
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?).into())
}

/// Only what a site can have as a name: the rest is refused, so that a strange
/// one cannot pretend anything on the screen.
fn is_name(name: &str) -> bool {
    name.len() <= LONGEST_NAME
        && name.contains('.')
        && !name.starts_with('.')
        && name.bytes().any(|byte| byte.is_ascii_alphabetic())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// The name that a packet tells, and its addresses.
fn read(packet: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let (protocol, to, content) = match packet.first()? >> 4 {
        4 => {
            let to = Ipv4Addr::from(*packet.get(16..)?.first_chunk::<4>()?);
            let header = usize::from(packet[0] & 0x0f) * 4;
            (packet[9], IpAddr::from(to), packet.get(header..)?)
        }
        6 => {
            let to = Ipv6Addr::from(*packet.get(24..)?.first_chunk::<16>()?);
            (packet[6], IpAddr::from(to), packet.get(40..)?)
        }
        _ => return None,
    };
    let (name, addresses) = match protocol {
        17 => dns(content.get(8..)?)?,
        6 => {
            let header = usize::from(content.get(12)? >> 4) * 4;
            (hello(content.get(header..)?)?, vec![to])
        }
        _ => return None,
    };
    let name = name.to_ascii_lowercase();
    is_name(&name).then_some((name, addresses))
}

/// The question of a DNS answer, and all the addresses given.
fn dns(bytes: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    const MOST: usize = 64;
    const INTERNET: usize = 1;
    let flags = u16_at(bytes, 2)?;
    // An answer, without any error, to one question.
    if flags & 0x800f != 0x8000 || u16_at(bytes, 4)? != 1 {
        return None;
    }
    let mut name = String::new();
    let mut at = 12;
    loop {
        let size = usize::from(*bytes.get(at)?);
        at += 1;
        match size {
            0 => break,
            1..=63 => {
                let label = std::str::from_utf8(bytes.get(at..at + size)?).ok()?;
                // One label with a dot would look like two.
                if label.contains('.') || name.len() > LONGEST_NAME {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(label);
                at += size;
            }
            _ => return None,
        }
    }
    at += 4;
    let mut addresses = Vec::new();
    for _ in 0..u16_at(bytes, 6)?.min(MOST) {
        // The owner: often another name of the same site, and always skipped.
        loop {
            // A message cut short still gives what came before.
            let Some(&size) = bytes.get(at) else { return Some((name, addresses)) };
            at += 1;
            match size {
                0 => break,
                1..=63 => at += usize::from(size),
                0xc0.. => {
                    at += 1;
                    break;
                }
                _ => return None,
            }
        }
        let (Some(kind), Some(class), Some(size)) =
            (u16_at(bytes, at), u16_at(bytes, at + 2), u16_at(bytes, at + 8))
        else {
            break;
        };
        at += 10;
        let Some(data) = bytes.get(at..at + size) else { break };
        at += size;
        match (class, kind) {
            (INTERNET, 1) => {
                addresses.extend(<[u8; 4]>::try_from(data).map(IpAddr::from));
            }
            (INTERNET, 28) => {
                addresses.extend(<[u8; 16]>::try_from(data).map(IpAddr::from));
            }
            _ => {}
        }
    }
    Some((name, addresses))
}

/// The site asked for at the start of an encrypted connection, which is not
/// encrypted yet.
fn hello(bytes: &[u8]) -> Option<String> {
    const SITE: usize = 0;
    if *bytes.first()? != 0x16 || *bytes.get(5)? != 1 {
        return None;
    }
    // After the two headers, the version and the random number.
    let mut at = 9 + 2 + 32;
    at += 1 + usize::from(*bytes.get(at)?);
    at += 2 + u16_at(bytes, at)?;
    at += 1 + usize::from(*bytes.get(at)?);
    at += 2;
    // Each turn moves by 4 bytes at least.
    loop {
        let (kind, size) = (u16_at(bytes, at)?, u16_at(bytes, at + 2)?);
        at += 4;
        if kind == SITE {
            // One list, whose first item is a name (0).
            if *bytes.get(at + 2)? != 0 {
                return None;
            }
            let name = bytes.get(at + 5..at + 5 + u16_at(bytes, at + 3)?)?;
            return Some(std::str::from_utf8(name).ok()?.to_owned());
        }
        at += size;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(protocol: u8, content: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0, 1, 1, 1, 1, 9, 9, 9, 9];
        bytes.extend(content);
        bytes
    }

    fn answer(name: &[u8]) -> Vec<u8> {
        let mut dns = vec![0, 53, 200, 0, 0, 0, 0, 0, 1, 2, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        dns.extend(name);
        dns.extend([0, 1, 0, 1]);
        // Another name, then two addresses.
        dns.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 3, 1, b'x', 0]);
        dns.extend([1, b'x', 0, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 20, 0, 0, 1]);
        dns.extend([0xc0, 40, 0, 28, 0, 1, 0, 0, 0, 9, 0, 16, 0x20, 1]);
        dns.extend([0; 14]);
        v4(17, &dns)
    }

    fn connection(name: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0; 20];
        tcp[12] = 0x50;
        tcp.extend([0x16, 3, 1, 0, 200, 1, 0, 0, 196, 3, 3]);
        tcp.extend([7; 32]);
        tcp.extend([2, 0, 0, 0, 2, 0x13, 1, 1, 0, 0, 90]);
        // Another extension comes first.
        tcp.extend([0, 23, 0, 1, 5, 0, 0]);
        let size = u8::try_from(name.len()).unwrap();
        tcp.extend([0, size + 5, 0, size + 3, 0, 0, size]);
        tcp.extend(name);
        v4(6, &tcp)
    }

    #[test]
    fn names_are_read_from_both_kinds_of_packets() {
        let (name, addresses) = read(&answer(b"\x03WWW\x03abc\x02fr\0")).unwrap();
        assert_eq!(name, "www.abc.fr");
        assert_eq!(addresses, ["20.0.0.1", "2001::"].map(|text| text.parse::<IpAddr>().unwrap()));
        let (name, addresses) = read(&connection(b"a.example")).unwrap();
        assert_eq!((name.as_str(), addresses[0]), ("a.example", [9, 9, 9, 9].into()));
    }

    #[test]
    fn strange_names_are_refused() {
        for name in
            [&b"\x05a\x1b.fr\0"[..], b"\x04a.fr\0", b"\x02fr\0", b"\0", b"\x02\xc3\xa9\x02fr\0"]
        {
            assert_eq!(read(&answer(name)), None, "{name:?}");
        }
        for name in [&b"a b.fr"[..], b".fr", b"10.0.0.1", b""] {
            assert_eq!(read(&connection(name)), None, "{name:?}");
        }
    }

    #[test]
    fn no_packet_can_crash_it() {
        let mut number = 1u32;
        for whole in [answer(b"\x03www\x02fr\0"), connection(b"a.example")] {
            for cut in 0..=whole.len() {
                for _ in 0..300 {
                    let mut packet = whole[..cut].to_vec();
                    for byte in packet.iter_mut().skip(20) {
                        number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        if number >> 28 == 0 {
                            *byte = (number >> 16) as u8;
                        }
                    }
                    read(&packet);
                }
            }
        }
    }

    #[test]
    fn the_book_is_bounded_and_forgets_the_oldest() {
        let mut book = Book::default();
        let address = |n: u32| IpAddr::from(Ipv4Addr::from(0x0a00_0000 + n));
        for n in 0..10_000 {
            book.learn(address(n), "a.fr");
            // Always in use.
            book.learn(address(0), "b.fr");
            assert!(book.entries.len() <= MAX_NAMED);
        }
        assert!(
            book.entries.contains_key(&address(0)) && book.entries.contains_key(&address(9_999))
        );
        assert!(!book.entries.contains_key(&address(1)));

        for name in ["c.fr", "d.fr", "e.fr", "c.fr"] {
            book.learn(address(0), name);
        }
        assert_eq!(book.entries[&address(0)].names, ["c.fr", "e.fr", "d.fr"]);
        let revision = book.revision;
        book.learn(address(0), "c.fr");
        book.learn(IpAddr::from([127, 0, 0, 1]), "c.fr");
        assert_eq!(book.answer(revision), Names { revision, list: None });
        assert!(book.answer(revision - 1).list.is_some());
    }
}
