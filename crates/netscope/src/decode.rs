//! What a frame says, for a person. Every byte comes from the network: nothing
//! is assumed about sizes, and texts are escaped.

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netscope_proto::Frame;

use crate::lang::tr;
use crate::text::escape;

const DNS: u16 = 53;
/// Names of the local network.
const MDNS: u16 = 5353;

/// What the first bytes of a TCP content look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Application {
    Tls,
    Http,
}

/// The same as the texts, to compare. Ends are the sender and the receiver.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub hardware: Option<[[u8; 6]; 2]>,
    /// Those of ARP too.
    pub addresses: Option<[IpAddr; 2]>,
    pub is_ip: bool,
    /// Number of the protocol over IP.
    pub transport: Option<u8>,
    pub ports: Option<[u16; 2]>,
    /// Of TCP.
    pub flags: Option<u8>,
    /// Bytes carried by TCP, without the headers.
    pub content: Option<u32>,
    pub application: Option<Application>,
    /// The name that DNS is asked for, in lower case.
    pub question: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub protocol: &'static str,
    pub from: String,
    pub to: String,
    pub info: String,
    pub facts: Facts,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn hardware(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

fn with_port(address: IpAddr, port: u16) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

pub fn summary(frame: &Frame) -> Summary {
    let bytes = frame.bytes.as_slice();
    let mut summary = Summary { protocol: "?", ..Summary::default() };
    let (Some(to), Some(from)) =
        (bytes.first_chunk(), bytes.get(6..).and_then(<[u8]>::first_chunk))
    else {
        summary.info = tr("trop courte", "too short").into();
        return summary;
    };
    summary.facts.hardware = Some([*from, *to]);
    (summary.from, summary.to) = (hardware(from), hardware(to));
    let mut at = 12;
    let mut kind = u16_at(bytes, at).unwrap_or(0);
    // Virtual networks.
    for _ in 0..2 {
        if matches!(kind, 0x8100 | 0x88a8) {
            at += 4;
            kind = u16_at(bytes, at).unwrap_or(0);
        }
    }
    let content = bytes.get(at + 2..).unwrap_or_default();
    let known = match kind {
        0x0800 => v4(content, &mut summary),
        0x86dd => v6(content, &mut summary),
        0x0806 => arp(content, &mut summary),
        _ => None,
    };
    if known.is_none() && summary.info.is_empty() {
        summary.info = match kind {
            0x0800 | 0x86dd | 0x0806 => tr("incomplète", "incomplete").into(),
            ..0x0600 => tr("réseau local", "local network").into(),
            _ => format!("type 0x{kind:04x}"),
        };
    }
    summary
}

fn arp(bytes: &[u8], summary: &mut Summary) -> Option<()> {
    let address = |at: usize| Some(Ipv4Addr::from(*bytes.get(at..)?.first_chunk::<4>()?));
    let (sender, target) = (address(14)?, address(24)?);
    summary.protocol = "ARP";
    summary.facts.addresses = Some([sender.into(), target.into()]);
    summary.info = match u16_at(bytes, 6)? {
        1 => tr!("qui a {target} ? demandé par {sender}", "who has {target}? asked by {sender}"),
        _ => tr!("{sender} est à {}", "{sender} is at {}", hardware(bytes.get(8..14)?)),
    };
    Some(())
}

fn v4(bytes: &[u8], summary: &mut Summary) -> Option<()> {
    let from = Ipv4Addr::from(*bytes.get(12..)?.first_chunk::<4>()?);
    let to = Ipv4Addr::from(*bytes.get(16..)?.first_chunk::<4>()?);
    let size = usize::from(bytes[0] & 0x0f) * 4;
    let total = usize::from(u16_at(bytes, 2)?);
    let place = u16_at(bytes, 6)? & 0x1fff;
    // Zero for the large packets that the card cuts later.
    let content = if total == 0 { None } else { total.checked_sub(size) };
    let rest = bytes.get(size..)?;
    transport(bytes[9], rest, content, place > 0, (from.into(), to.into()), summary)
}

fn v6(bytes: &[u8], summary: &mut Summary) -> Option<()> {
    const FRAGMENT: u8 = 44;
    let from = Ipv6Addr::from(*bytes.get(8..)?.first_chunk::<16>()?);
    let to = Ipv6Addr::from(*bytes.get(24..)?.first_chunk::<16>()?);
    let mut content = Some(usize::from(u16_at(bytes, 4)?)).filter(|&size| size > 0);
    let mut next = bytes[6];
    let mut rest = bytes.get(40..)?;
    let mut later = false;
    for _ in 0..6 {
        let size = match next {
            0 | 43 | 60 => 8 + 8 * usize::from(*rest.get(1)?),
            FRAGMENT => 8,
            _ => break,
        };
        later |= next == FRAGMENT && u16_at(rest, 2)? >> 3 > 0;
        next = *rest.first()?;
        rest = rest.get(size..)?;
        content = content.and_then(|content| content.checked_sub(size));
    }
    transport(next, rest, content, later, (from.into(), to.into()), summary)
}

/// `content` is the size of `bytes` before the capture cut them, if known.
fn transport(
    protocol: u8,
    bytes: &[u8],
    content: Option<usize>,
    later: bool,
    (from, to): (IpAddr, IpAddr),
    summary: &mut Summary,
) -> Option<()> {
    (summary.from, summary.to) = (from.to_string(), to.to_string());
    summary.facts.addresses = Some([from, to]);
    summary.facts.is_ip = true;
    summary.facts.transport = Some(protocol);
    if later {
        summary.protocol = "IP";
        summary.info = tr("suite d'un paquet découpé", "rest of a split packet").into();
        return Some(());
    }
    let ports = Some((u16_at(bytes, 0), u16_at(bytes, 2)));
    let mut show_ports = || {
        let (Some(a), Some(b)) = ports? else { return None };
        (summary.from, summary.to) = (with_port(from, a), with_port(to, b));
        summary.facts.ports = Some([a, b]);
        Some((a, b))
    };
    match protocol {
        6 => {
            show_ports()?;
            summary.protocol = "TCP";
            let header = usize::from(bytes.get(12)? >> 4) * 4;
            let flags = *bytes.get(13)?;
            let names = [(2, "SYN"), (1, "FIN"), (4, "RST"), (16, "ACK")];
            let names = names.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, name)| *name);
            summary.info = names.collect::<Vec<_>>().join(" ");
            summary.facts.flags = Some(flags);
            let size = content.and_then(|content| content.checked_sub(header));
            summary.facts.content = size.and_then(|size| u32::try_from(size).ok());
            // Without a known size, what follows the header is content too.
            if size != Some(0) {
                if let Some(size) = size {
                    summary.info = tr!("{size} octets", "{size} bytes");
                }
                application(bytes.get(header..).unwrap_or_default(), summary);
            }
        }
        17 => {
            let (a, b) = show_ports()?;
            summary.protocol = "UDP";
            let size = usize::from(u16_at(bytes, 4)?).saturating_sub(8);
            summary.info = tr!("{size} octets", "{size} bytes");
            if (a == DNS || b == DNS || a == MDNS)
                && let Some((text, question)) = dns(bytes.get(8..)?)
            {
                summary.protocol = "DNS";
                summary.info = text;
                summary.facts.question = question;
            }
        }
        1 | 58 => {
            summary.protocol = "ICMP";
            let kind = *bytes.first()?;
            summary.info = match (protocol, kind) {
                (1, 8) | (58, 128) => "ping".into(),
                (1, 0) | (58, 129) => tr("réponse au ping", "ping reply").into(),
                (1, 3) | (58, 1) => tr("destination injoignable", "destination unreachable").into(),
                (1, 11) | (58, 3) => tr("durée de vie dépassée", "time to live exceeded").into(),
                (58, 2) => tr("paquet trop gros", "packet too big").into(),
                (58, 133..=136) => tr("voisins et routeurs", "neighbours and routers").into(),
                _ => format!("type {kind}"),
            };
        }
        2 => summary.protocol = "IGMP",
        50 => summary.protocol = "ESP",
        47 => summary.protocol = "GRE",
        _ => {
            summary.protocol = "IP";
            summary.info = tr!("protocole {protocol}", "protocol {protocol}");
        }
    }
    Some(())
}

/// Recognizes the start of a message. What follows in other frames is only TCP.
fn application(content: &[u8], summary: &mut Summary) {
    const LONGEST: usize = 200;
    const METHODS: [&[u8]; 8] =
        [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"HTTP/1."];
    if let [0x14..=0x17, 3, ..] = content {
        summary.protocol = "TLS";
        summary.facts.application = Some(Application::Tls);
    } else if METHODS.iter().any(|method| content.starts_with(method)) {
        let line = content.split(|&byte| byte == b'\r' || byte == b'\n').next();
        let line = line.unwrap_or_default();
        summary.protocol = "HTTP";
        summary.info = escape(&line[..line.len().min(LONGEST)]);
        summary.facts.application = Some(Application::Http);
    }
}

/// What a DNS message says, and the name of its first question.
fn dns(bytes: &[u8]) -> Option<(String, Option<String>)> {
    let flags = u16_at(bytes, 2)?;
    let answer = flags & 0x8000 != 0;
    if u16_at(bytes, 4)? == 0 {
        return Some((
            if answer { tr("annonce", "announcement") } else { "question" }.into(),
            None,
        ));
    }
    let mut name = String::new();
    let mut rest = bytes.get(12..)?;
    loop {
        let size = usize::from(*rest.first()?);
        match size {
            0 => break,
            1..=63 => {
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&escape(rest.get(1..=size)?));
                rest = rest.get(size + 1..)?;
            }
            _ => return None,
        }
    }
    let what = match (answer, flags & 0x0f) {
        (false, _) => tr("demande", "query"),
        (true, 0) => tr("réponse", "answer"),
        (true, 3) => tr("n'existe pas", "does not exist"),
        (true, _) => tr("échec", "failure"),
    };
    Some((format!("{what} {name}"), Some(name.to_lowercase())))
}

/// Offset, bytes, and the same as text: "0010  45 00 …  E.". Each line has
/// `size` bytes and takes 8 + 4 * `size` columns.
pub fn dump(bytes: &[u8], size: usize, lines: usize) -> Vec<String> {
    let chunks = bytes.chunks(size).enumerate().take(lines);
    let wide = 5 + 3 * size;
    chunks
        .map(|(i, chunk)| {
            let mut line = format!("{:04x} ", i * size);
            for byte in chunk {
                // Writing to a String cannot fail.
                _ = write!(line, " {byte:02x}");
            }
            let text = chunk
                .iter()
                .map(|&byte| if (b' '..=b'~').contains(&byte) { char::from(byte) } else { '·' });
            line = format!("{line:<wide$}  ");
            line.extend(text);
            line
        })
        .collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn frame(kind: u16, content: &[u8]) -> Frame {
        let mut bytes = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
        bytes.extend(kind.to_be_bytes());
        bytes.extend(content);
        let length = u32::try_from(bytes.len()).unwrap();
        Frame { time: 0, length, outgoing: true, bytes }
    }

    pub fn packet(protocol: u8, content: &[u8]) -> Frame {
        let mut bytes = vec![0x45, 0];
        bytes.extend(u16::try_from(20 + content.len()).unwrap().to_be_bytes());
        bytes.extend([0, 0, 0, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        bytes.extend(content);
        frame(0x0800, &bytes)
    }

    pub fn dns_question(name: &[u8]) -> Frame {
        let mut content = vec![200, 0, 0, 53, 0, 0, 0, 0, 1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        content.extend(name);
        packet(17, &content)
    }

    #[test]
    fn usual_frames_are_told() {
        let mut tcp =
            vec![0x01, 0xbb, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x12, 0, 0, 0, 0, 0, 0];
        let text = |frame: &Frame| {
            let Summary { protocol, from, to, info, .. } = summary(frame);
            format!("{protocol} {from} {to} {info}")
        };
        assert_eq!(text(&packet(6, &tcp)), "TCP 10.0.0.1:443 10.0.0.2:49152 SYN ACK");
        tcp.extend([0; 7]);
        assert_eq!(text(&packet(6, &tcp)), "TCP 10.0.0.1:443 10.0.0.2:49152 7 octets");
        assert_eq!(
            text(&dns_question(b"\x02a\x1b\x03com\0\0\x01\0\x01")),
            "DNS 10.0.0.1:51200 10.0.0.2:53 demande a\\x1b.com"
        );
        assert_eq!(text(&packet(1, &[8, 0])), "ICMP 10.0.0.1 10.0.0.2 ping");
        let mut v6 = vec![0x60, 0, 0, 0, 0, 16, 60, 64];
        v6.extend([0; 32]);
        v6.extend([58, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(text(&frame(0x86dd, &v6)), "ICMP :: :: réponse au ping");
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 1];
        arp.extend([0, 0, 0, 0, 0, 0, 10, 0, 0, 9]);
        assert!(text(&frame(0x0806, &arp)).ends_with("qui a 10.0.0.9 ? demandé par 10.0.0.1"));
    }

    #[test]
    fn no_frame_can_crash_it() {
        let whole = dns_question(b"\x01a\xc0\x0c");
        let mut number = 1u32;
        for cut in 0..=whole.bytes.len() {
            for _ in 0..200 {
                let mut frame = whole.clone();
                frame.bytes.truncate(cut);
                // Any generator does: what matters is that all fields vary.
                for byte in frame.bytes.iter_mut().skip(12) {
                    number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    if number >> 29 == 0 {
                        *byte = (number >> 16) as u8;
                    }
                }
                summary(&frame);
                dump(&frame.bytes, 16, 100);
            }
        }
    }
}
