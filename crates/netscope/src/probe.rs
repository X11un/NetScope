//! Small network trials, without any privilege: ping, TCP connection, DNS.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use rustix::net::{
    AddressFamily, SocketFlags, SocketType, connect, ipproto, netdevice, socket_with,
};

const PATIENCE: Duration = Duration::from_millis(1500);
const DNS_PATIENCE: Duration = Duration::from_secs(2);
const DNS_PORT: u16 = 53;
const DNS_HEADER: usize = 12;

/// `card` is needed for the addresses that only have a meaning on one card.
fn place(address: IpAddr, port: u16, card: u32) -> SocketAddr {
    match address {
        IpAddr::V6(v6) if v6.is_unicast_link_local() => SocketAddrV6::new(v6, port, 0, card).into(),
        _ => SocketAddr::new(address, port),
    }
}

/// Receives until `accept` recognizes an answer, or the time is over.
fn wait_for<T>(
    socket: &UdpSocket,
    patience: Duration,
    accept: impl Fn(&[u8]) -> Option<T>,
) -> Option<T> {
    let deadline = Instant::now() + patience;
    let mut buffer = [0; 1500];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        socket.set_read_timeout(Some(left)).ok()?;
        let length = socket.recv(&mut buffer).ok()?;
        if let Some(answer) = accept(&buffer[..length]) {
            return Some(answer);
        }
    }
}

/// How long the answer took. None without answer, or if the system does not
/// let users ping.
pub fn ping(address: IpAddr, card: u32) -> Option<Duration> {
    let (family, protocol, request, reply) = match address {
        IpAddr::V4(_) => (AddressFamily::INET, ipproto::ICMP, 8, 0),
        IpAddr::V6(_) => (AddressFamily::INET6, ipproto::ICMPV6, 128, 129),
    };
    // The kernel fills the identifier and the checksum, and only gives back the
    // answers to this socket.
    let socket =
        socket_with(family, SocketType::DGRAM, SocketFlags::CLOEXEC, Some(protocol)).ok()?;
    connect(&socket, &place(address, 0, card)).ok()?;
    let socket = UdpSocket::from(socket);
    let start = Instant::now();
    socket.send(&[request, 0, 0, 0, 0, 0, 0, 1]).ok()?;
    wait_for(&socket, PATIENCE, |bytes| (bytes.first() == Some(&reply)).then_some(()))?;
    Some(start.elapsed())
}

/// How long it took to connect.
pub fn reach(address: IpAddr, port: u16) -> Option<Duration> {
    let start = Instant::now();
    TcpStream::connect_timeout(&SocketAddr::new(address, port), PATIENCE).ok()?;
    Some(start.elapsed())
}

/// Whether a machine answers to a connection, even to refuse it.
pub fn is_there(address: IpAddr, card: u32) -> bool {
    const WEB: u16 = 80;
    match TcpStream::connect_timeout(&place(address, WEB, card), PATIENCE) {
        Ok(_) => true,
        Err(error) => error.kind() == ErrorKind::ConnectionRefused,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dns {
    Answers(Duration),
    /// The server is there but could not find: the code of its answer.
    Fails(u8),
    Silent,
}

/// Asks for a name that nobody asked before, so that no memory can answer
/// instead of the network.
fn question(number: u64) -> Vec<u8> {
    let [a, b, ..] = number.to_be_bytes();
    // Identifier, "please search for me", one question.
    let mut bytes = vec![a, b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let label = format!("netscope-{number:016x}");
    for part in [label.as_str(), "example", "com"] {
        bytes.push(u8::try_from(part.len()).unwrap_or(0));
        bytes.extend(part.as_bytes());
    }
    // End of the name, type A, class Internet.
    bytes.extend([0, 0, 1, 0, 1]);
    bytes
}

/// The code of the answer to this question. None if it is something else.
fn answer_code(question: &[u8], bytes: &[u8]) -> Option<u8> {
    let flags = bytes.get(2..4)?;
    let same = bytes.get(..2)? == &question[..2] && bytes.len() >= DNS_HEADER;
    (same && flags[0] & 0x80 != 0).then_some(flags[1] & 0x0f)
}

/// `server` is an address, maybe followed by % and a card.
fn ask<T>(server: &str, question: &[u8], accept: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    let (address, card) = server.split_once('%').unwrap_or((server, ""));
    let address: IpAddr = address.parse().ok()?;
    let any = if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(any).ok()?;
    let index = card.parse().or_else(|_| netdevice::name_to_index(&socket, card)).unwrap_or(0);
    // Connected: the kernel drops what does not come from the server.
    socket.connect(place(address, DNS_PORT, index)).ok()?;
    socket.send(question).ok()?;
    wait_for(&socket, DNS_PATIENCE, accept)
}

pub fn dns(server: &str) -> Dns {
    const NO_ERROR: u8 = 0;
    /// "This name does not exist": as expected, and the DNS works.
    const NO_SUCH_NAME: u8 = 3;
    let question = question(RandomState::new().build_hasher().finish());
    let start = Instant::now();
    match ask(server, &question, |bytes| answer_code(&question, bytes)) {
        None => Dns::Silent,
        Some(NO_ERROR | NO_SUCH_NAME) => Dns::Answers(start.elapsed()),
        Some(code) => Dns::Fails(code),
    }
}

/// The address from which Cloudflare sees a question come: the one of the box
/// in IPv4, nearly always. `server` must be one of theirs.
pub fn public_address(server: &str) -> Option<IpAddr> {
    let number = RandomState::new().build_hasher().finish();
    let [a, b, ..] = number.to_be_bytes();
    let mut question = vec![a, b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    // Type TXT, class CHAOS: about the server itself, not the Internet.
    question.extend(b"\x06whoami\x0acloudflare\0\0\x10\0\x03");
    ask(server, &question, |bytes| address_in(&question, bytes))
}

/// The address written in the first answer. Anything else is refused.
fn address_in(question: &[u8], bytes: &[u8]) -> Option<IpAddr> {
    answer_code(question, bytes).filter(|&code| code == 0)?;
    let mut rest = bytes.get(question.len()..)?;
    if bytes.get(DNS_HEADER..question.len())? != &question[DNS_HEADER..] {
        return None;
    }
    // The name: a pointer to the question, or the same again.
    let name = &question[DNS_HEADER..question.len() - 4];
    rest = rest.strip_prefix(&[0xc0, 12]).or_else(|| rest.strip_prefix(name))?;
    rest = rest.strip_prefix(&[0, 16, 0, 3])?;
    // Then a time to live, the size of the data and the size of the text.
    let length = usize::from(*rest.get(6)?);
    std::str::from_utf8(rest.get(7..7 + length)?).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_answer_to_the_question_counts() {
        let asked = question(0x1234_0000_0000_0001);
        assert_eq!(asked[..2], [0x12, 0x34]);
        assert_eq!(asked[12], 25);
        assert_eq!(asked.len(), 12 + 26 + 8 + 4 + 5);
        // Our own question is not an answer.
        assert_eq!(answer_code(&asked, &asked), None);
        let mut answer = asked.clone();
        answer[2..4].copy_from_slice(&[0x81, 0x83]);
        assert_eq!(answer_code(&asked, &answer), Some(3));
        assert_eq!(answer_code(&asked, &answer[..11]), None);
        answer[0] ^= 1;
        assert_eq!(answer_code(&asked, &answer), None);
        assert_eq!(answer_code(&asked, &[]), None);
    }

    #[test]
    fn a_public_address_is_read_only_from_a_whole_answer() {
        let mut asked = vec![7, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        asked.extend(b"\x01a\0\0\x10\0\x03");
        let answer = |text: &str| {
            let mut bytes = asked.clone();
            bytes[2..4].copy_from_slice(&[0x81, 0x80]);
            bytes.extend([0xc0, 12, 0, 16, 0, 3, 0, 0, 0, 0, 0]);
            let length = u8::try_from(text.len()).unwrap();
            bytes.extend([length + 1, length]);
            bytes.extend(text.as_bytes());
            bytes
        };
        let good = answer("192.0.2.7");
        assert_eq!(address_in(&asked, &good), "192.0.2.7".parse().ok());
        assert_eq!(address_in(&asked, &answer("2001:db8::1")), "2001:db8::1".parse().ok());
        assert_eq!(address_in(&asked, &answer("\x1b[2J")), None);
        for length in 0..good.len() {
            assert_eq!(address_in(&asked, &good[..length]), None);
        }
    }
}
