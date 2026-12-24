//! Minimal, read-only rtnetlink client.
//!
//! Everything received is treated as untrusted: each length is checked before
//! the bytes it describes are read.

use crate::lang::tr;
use std::fmt;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recvfrom, sendto, socket_with,
};

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;

const MESSAGE_HEADER: usize = 16;
const ATTRIBUTE_HEADER: usize = 4;
/// The two high bits of an attribute type are flags.
const ATTRIBUTE_TYPE_MASK: u16 = 0x3fff;

/// Larger than any datagram the kernel builds for a dump.
const RECEIVE_BUFFER: usize = 1024 * 1024;
const MAX_DUMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_FOREIGN_DATAGRAMS: usize = 16;
const DEADLINE: Duration = Duration::from_secs(1);
const ATTEMPTS: usize = 3;
const SEQUENCE: u32 = 1;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    System(Errno),
    Timeout,
    Malformed,
    TooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System(errno) => {
                write!(f, "{}", std::io::Error::from_raw_os_error(errno.raw_os_error()))
            }
            Self::Timeout => f.write_str(tr(
                "le noyau n'a pas répondu à temps",
                "the kernel did not answer in time",
            )),
            Self::Malformed => {
                f.write_str(tr("réponse invalide du noyau", "invalid answer from the kernel"))
            }
            Self::TooLarge => {
                f.write_str(tr("réponse du noyau trop grande", "answer from the kernel too large"))
            }
        }
    }
}

impl From<Errno> for Error {
    fn from(errno: Errno) -> Self {
        // A socket receive timeout is reported as EAGAIN.
        if errno == Errno::AGAIN { Self::Timeout } else { Self::System(errno) }
    }
}

/// Splits `count` bytes off the front of `bytes`.
fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Result<&'a [u8], Error> {
    let (head, tail) = bytes.split_at_checked(count).ok_or(Error::Malformed)?;
    *bytes = tail;
    Ok(head)
}

/// Skips the padding that aligns `length` to 4 bytes. The last item may lack it.
fn skip_padding(bytes: &mut &[u8], length: usize) {
    let padding = length.wrapping_neg() % 4;
    *bytes = &bytes[padding.min(bytes.len())..];
}

pub fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    let end = offset.checked_add(2).ok_or(Error::Malformed)?;
    let raw = bytes.get(offset..end).ok_or(Error::Malformed)?;
    Ok(u16::from_ne_bytes(raw.try_into().map_err(|_| Error::Malformed)?))
}

pub fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let end = offset.checked_add(4).ok_or(Error::Malformed)?;
    let raw = bytes.get(offset..end).ok_or(Error::Malformed)?;
    Ok(u32::from_ne_bytes(raw.try_into().map_err(|_| Error::Malformed)?))
}

pub fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    let end = offset.checked_add(8).ok_or(Error::Malformed)?;
    let raw = bytes.get(offset..end).ok_or(Error::Malformed)?;
    Ok(u64::from_ne_bytes(raw.try_into().map_err(|_| Error::Malformed)?))
}

/// The attributes of a message: `(type, value)` pairs.
pub struct Attributes<'a>(pub &'a [u8]);

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<(u16, &'a [u8]), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let item = self.read();
        if item.is_err() {
            self.0 = &[]; // nothing after a bad length can be trusted
        }
        Some(item)
    }
}

impl<'a> Attributes<'a> {
    fn read(&mut self) -> Result<(u16, &'a [u8]), Error> {
        let header = take(&mut self.0, ATTRIBUTE_HEADER)?;
        let length = usize::from(u16_at(header, 0)?);
        let kind = u16_at(header, 2)? & ATTRIBUTE_TYPE_MASK;
        let value =
            take(&mut self.0, length.checked_sub(ATTRIBUTE_HEADER).ok_or(Error::Malformed)?)?;
        skip_padding(&mut self.0, length);
        Ok((kind, value))
    }
}

#[derive(Default)]
struct Progress {
    done: bool,
    interrupted: bool,
}

/// Reads the messages of one datagram and passes the wanted ones to `each`.
fn read_datagram(
    mut bytes: &[u8],
    wanted: u16,
    progress: &mut Progress,
    each: &mut dyn FnMut(&[u8]),
) -> Result<(), Error> {
    while !bytes.is_empty() && !progress.done {
        let header = take(&mut bytes, MESSAGE_HEADER)?;
        let length = usize::try_from(u32_at(header, 0)?).map_err(|_| Error::Malformed)?;
        let kind = u16_at(header, 4)?;
        let flags = u16_at(header, 6)?;
        let sequence = u32_at(header, 8)?;
        let payload =
            take(&mut bytes, length.checked_sub(MESSAGE_HEADER).ok_or(Error::Malformed)?)?;
        skip_padding(&mut bytes, length);

        if sequence != SEQUENCE {
            return Err(Error::Malformed);
        }
        progress.interrupted |= flags & NLM_F_DUMP_INTR != 0;
        match kind {
            NLMSG_NOOP => {}
            NLMSG_ERROR | NLMSG_DONE => {
                // Both start with zero or a negated errno.
                let code = u32_at(payload, 0)?.cast_signed();
                if code != 0 {
                    return Err(Errno::from_raw_os_error(code.wrapping_neg()).into());
                }
                progress.done = true;
            }
            _ if kind == wanted => each(payload),
            _ => return Err(Error::Malformed),
        }
    }
    Ok(())
}

fn request(kind: u16, flags: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    let length = u32::try_from(MESSAGE_HEADER + body.len()).map_err(|_| Error::TooLarge)?;
    let mut message = Vec::with_capacity(MESSAGE_HEADER + body.len());
    message.extend(length.to_ne_bytes());
    message.extend(kind.to_ne_bytes());
    message.extend((NLM_F_REQUEST | flags).to_ne_bytes());
    message.extend(SEQUENCE.to_ne_bytes());
    message.extend(0u32.to_ne_bytes());
    message.extend(body);
    Ok(message)
}

/// An attribute for a request.
pub fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Values are a few bytes; a wrong length would be refused by the kernel.
    bytes.extend(u16::try_from(value.len() + ATTRIBUTE_HEADER).unwrap_or(0).to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

/// One attempt, on its own socket so that no late reply of another attempt can
/// be mixed in. Returns whether the kernel listed a consistent state.
fn exchange(
    kind: u16,
    flags: u16,
    body: &[u8],
    wanted: u16,
    deadline: Instant,
    each: &mut dyn FnMut(&[u8]),
) -> Result<bool, Error> {
    // For NETLINK_ROUTE, rustix takes no protocol.
    let socket = socket_with(AddressFamily::NETLINK, SocketType::RAW, SocketFlags::CLOEXEC, None)?;
    let kernel = SocketAddrNetlink::new(0, 0);
    sendto(&socket, &request(kind, flags, body)?, SendFlags::empty(), &kernel)?;

    let mut buffer = vec![0u8; RECEIVE_BUFFER];
    let mut progress = Progress::default();
    let mut total = 0usize;
    let mut foreign = 0usize;
    while !progress.done {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Timeout);
        }
        set_socket_timeout(&socket, Timeout::Recv, Some(left))?;
        // With TRUNC, the returned length is the real one, even if it did not fit.
        let (_, length, sender) = match recvfrom(&socket, &mut buffer[..], RecvFlags::TRUNC) {
            Err(Errno::INTR) => continue,
            other => other?,
        };
        // Only the kernel has port 0; any other process could send us messages.
        let from_kernel = sender
            .and_then(|address| SocketAddrNetlink::try_from(address).ok())
            .is_some_and(|address| address.pid() == 0);
        if !from_kernel {
            foreign += 1;
            if foreign > MAX_FOREIGN_DATAGRAMS {
                return Err(Error::Malformed);
            }
            continue;
        }
        let datagram = buffer.get(..length).ok_or(Error::TooLarge)?;
        total += length;
        if length == 0 {
            return Err(Error::Malformed);
        }
        if total > MAX_DUMP_BYTES {
            return Err(Error::TooLarge);
        }
        read_datagram(datagram, wanted, &mut progress, each)?;
    }
    Ok(!progress.interrupted)
}

/// Asks the kernel for a list and decodes each entry with `decode`.
///
/// The boolean is false when the list changed while it was read, on every
/// attempt: entries may then be missing or repeated.
pub fn dump<T>(
    kind: u16,
    body: &[u8],
    wanted: u16,
    mut decode: impl FnMut(&mut T, &[u8]),
) -> Result<(T, bool), Error>
where
    T: Default,
{
    let deadline = Instant::now() + DEADLINE;
    let mut attempt = 1;
    loop {
        let mut list = T::default();
        let result = exchange(kind, NLM_F_DUMP, body, wanted, deadline, &mut |payload| {
            decode(&mut list, payload);
        });
        match result {
            Ok(consistent) if consistent || attempt == ATTEMPTS => return Ok((list, consistent)),
            // ENOBUFS: the kernel dropped part of the reply.
            Err(error) if error != Error::System(Errno::NOBUFS) || attempt == ATTEMPTS => {
                return Err(error);
            }
            _ => attempt += 1,
        }
    }
}

/// Asks the kernel for one thing. Its acknowledgement ends the answer.
pub fn get(kind: u16, body: &[u8], wanted: u16, each: &mut dyn FnMut(&[u8])) -> Result<(), Error> {
    exchange(kind, NLM_F_ACK, body, wanted, Instant::now() + DEADLINE, each).map(|_| ())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn message(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = request(kind, 0, payload).unwrap();
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn read(bytes: &[u8]) -> (Result<(), Error>, Progress, usize) {
        let mut progress = Progress::default();
        let mut count = 0;
        let result = read_datagram(bytes, 16, &mut progress, &mut |_| count += 1);
        (result, progress, count)
    }

    #[test]
    fn a_list_ends_only_with_done() {
        let mut bytes = message(16, 0, &[1, 2, 3, 4, 5]);
        bytes.extend(message(16, 0, &[1]));
        let (result, progress, count) = read(&bytes);
        assert_eq!((result, progress.done, count), (Ok(()), false, 2));

        bytes.extend(message(NLMSG_DONE, NLM_F_DUMP_INTR, &[0; 4]));
        let (result, progress, _) = read(&bytes);
        assert_eq!((result, progress.done, progress.interrupted), (Ok(()), true, true));
    }

    #[test]
    fn a_kernel_error_is_reported() {
        let code = (-Errno::PERM.raw_os_error()).to_ne_bytes();
        for kind in [NLMSG_ERROR, NLMSG_DONE] {
            assert_eq!(read(&message(kind, 0, &code)).0, Err(Error::System(Errno::PERM)));
        }
    }

    #[test]
    fn bad_message_lengths_are_refused() {
        let good = message(16, 0, &[0; 32]);
        for cut in 1..good.len() {
            assert_eq!(read(&good[..cut]).0, Err(Error::Malformed), "cut at {cut}");
        }
        for length in [0u32, 15, 1000, u32::MAX] {
            let mut bad = good.clone();
            bad[..4].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(read(&bad).0, Err(Error::Malformed), "length {length}");
        }
    }

    #[test]
    fn bad_attribute_lengths_stop_the_iteration() {
        for length in [0u16, 3, 9, u16::MAX] {
            let mut bytes = attribute(1, &[0; 4]);
            bytes[..2].copy_from_slice(&length.to_ne_bytes());
            let items: Vec<_> = Attributes(&bytes).collect();
            assert_eq!(items, [Err(Error::Malformed)], "length {length}");
        }
    }
}
