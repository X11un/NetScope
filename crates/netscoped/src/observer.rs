//! Which program talks to which address. Without a history, runs only while
//! somebody asks.

use std::net::Ipv6Addr;
use std::time::Duration;

use libbpf_rs::{Link, MapCore, MapFlags, Object};
use netscope_proto::{Flow, MAX_FLOWS, ProgramPath, Programs, Protocol, Refusal};

use crate::kernel::{Aligned, internal, open, read_u64, table};

static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/programs.bpf.o")));

/// Time without any question after which the kernel stops counting.
const UNUSED: Duration = Duration::from_secs(10);
/// Time after which a silent flow is forgotten.
const FORGOTTEN: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(30);
/// `max_entries` of the table.
const TABLE_SIZE: usize = 8192;

struct Running {
    /// First field, so that they are detached before the programs are freed.
    _links: Vec<Link>,
    object: Object,
    started: Duration,
    asked: Duration,
}

#[derive(Default)]
pub struct Observer {
    running: Option<Running>,
    retry: Option<Duration>,
    /// Never stops by itself.
    permanent: bool,
}

impl Observer {
    pub fn set_permanent(&mut self, permanent: bool) {
        self.permanent = permanent;
    }

    pub fn refresh(&mut self, now: Duration) {
        if self.wake().is_some_and(|time| now >= time) {
            self.running = None;
        }
    }

    pub fn wake(&self) -> Option<Duration> {
        self.running.as_ref().filter(|_| !self.permanent).map(|running| running.asked + UNUSED)
    }

    fn running(&mut self, now: Duration) -> Result<&Running, Refusal> {
        if self.running.is_none() {
            // Loading is costly: a failure is not repeated at each question.
            if self.retry.is_some_and(|time| now < time) {
                return Err(Refusal::Internal);
            }
            self.retry = Some(now + RETRY);
            self.running = Some(start(now)?);
            self.retry = None;
        }
        let running = self.running.as_mut().ok_or(Refusal::Internal)?;
        running.asked = now;
        Ok(running)
    }

    /// The most recent flows.
    pub fn report(&mut self, now: Duration) -> Result<Programs, Refusal> {
        let running = self.running(now)?;
        let (mut flows, complete) = running.flows(now)?;
        let omitted = flows.len().saturating_sub(MAX_FLOWS);
        flows.truncate(MAX_FLOWS);
        Ok(Programs {
            started: millis(running.started),
            read: millis(now),
            paths: running.paths(&flows)?,
            flows,
            complete: omitted == 0 && complete,
        })
    }

    /// All the flows, and whether none is missing.
    pub fn flows(&mut self, now: Duration) -> Result<(Vec<Flow>, bool), Refusal> {
        self.running(now)?.flows(now)
    }

    /// The paths of the processes in `flows`.
    pub fn paths(&self, flows: &[Flow]) -> Result<Vec<ProgramPath>, Refusal> {
        self.running.as_ref().ok_or(Refusal::Internal)?.paths(flows)
    }
}

fn start(now: Duration) -> Result<Running, Refusal> {
    let object =
        open(OBJECT)?.load().map_err(|error| internal("chargement de l'observation", error))?;
    let links = object
        .progs_mut()
        .map(|program| program.attach())
        .collect::<Result<_, _>>()
        .map_err(|error| internal("accroche de l'observation", error))?;
    Ok(Running { _links: links, object, started: now, asked: now })
}

impl Running {
    /// The most recent first.
    fn flows(&self, now: Duration) -> Result<(Vec<Flow>, bool), Refusal> {
        let table_of_flows = table(&self.object, "flows")?;
        // Bounded even if programs add flows faster than they are read.
        let keys: Vec<Vec<u8>> = table_of_flows.keys().take(2 * TABLE_SIZE).collect();
        let mut flows = Vec::with_capacity(keys.len());
        for key in &keys {
            let Ok(Some(value)) = table_of_flows.lookup(key, MapFlags::ANY) else { continue };
            let Some((last, flow)) = decode(key, &value) else {
                return Err(internal("table eBPF", "format inattendu"));
            };
            if now.saturating_sub(last) > FORGOTTEN {
                // A failure only means that it stays a little longer.
                _ = table_of_flows.delete(key);
            } else {
                flows.push((last, flow));
            }
        }
        flows.sort_unstable_by_key(|(last, _)| std::cmp::Reverse(*last));
        let complete = read_u64(&self.object, "missed", &[0; 4]) == Some(0);
        Ok((flows.into_iter().map(|(_, flow)| flow).collect(), complete))
    }

    fn paths(&self, flows: &[Flow]) -> Result<Vec<ProgramPath>, Refusal> {
        let table = table(&self.object, "paths")?;
        let mut wanted: Vec<(u32, &str)> =
            flows.iter().map(|flow| (flow.pid, flow.name.as_str())).collect();
        wanted.sort_unstable();
        wanted.dedup();
        let paths = wanted.into_iter().filter_map(|(pid, name)| {
            // `struct process`. A name that is not text has no path here.
            let mut key = [0; 20];
            key[..4].copy_from_slice(&pid.to_ne_bytes());
            key[4..].get_mut(..name.len())?.copy_from_slice(name.as_bytes());
            let path = table.lookup(&key, MapFlags::ANY).ok()??;
            let end = path.iter().position(|&byte| byte == 0)?;
            // A path altered to become text would not match when blocking.
            let path = std::str::from_utf8(&path[..end]).ok()?.to_owned();
            Some(ProgramPath { pid, name: name.to_owned(), path })
        });
        Ok(paths.collect())
    }
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

/// Up to the first zero. The interface escapes it before showing it.
fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// `struct flow` and `struct usage` of bpf/programs.bpf.c.
fn decode(key: &[u8], value: &[u8]) -> Option<(Duration, Flow)> {
    if key.len() != 40 || value.len() != 64 {
        return None;
    }
    let address: [u8; 16] = key[4..20].try_into().ok()?;
    let executable = text(&value[28..64]);
    let flow = Flow {
        pid: u32_at(key, 0)?,
        user: u32_at(value, 24)?,
        name: text(&key[24..40]),
        executable: (!executable.is_empty()).then_some(executable),
        address: Ipv6Addr::from(address).to_canonical(),
        port: u16::from_ne_bytes([key[20], key[21]]),
        protocol: match key[22] {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            1 => Protocol::Ping,
            // Not numbers of protocols: see `enum kind`.
            252 => Protocol::Other,
            253 => Protocol::Mptcp,
            254 => Protocol::Frame,
            255 => Protocol::Raw,
            _ => return None,
        },
        served: key[23] != 0,
        received: u64_at(value, 0)?,
        sent: u64_at(value, 8)?,
    };
    Some((Duration::from_nanos(u64_at(value, 16)?), flow))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flow_has_the_layout_of_the_ebpf_program() {
        let mut key = vec![0; 40];
        key[..4].copy_from_slice(&321u32.to_ne_bytes());
        key[14..20].copy_from_slice(&[0xff, 0xff, 10, 0, 0, 2]);
        key[20..22].copy_from_slice(&443u16.to_ne_bytes());
        key[22] = 6;
        key[24..28].copy_from_slice(b"curl");
        let mut value = vec![0; 64];
        for (offset, number) in [(0, 5u64), (8, 7), (16, 3_000_000_000)] {
            value[offset..offset + 8].copy_from_slice(&number.to_ne_bytes());
        }
        value[24..28].copy_from_slice(&1000u32.to_ne_bytes());
        let (last, flow) = decode(&key, &value).unwrap();
        assert_eq!(last, Duration::from_secs(3));
        assert_eq!((flow.pid, flow.user, flow.name.as_str()), (321, 1000, "curl"));
        assert_eq!((flow.address, flow.port), ("10.0.0.2".parse().unwrap(), 443));
        assert_eq!((flow.received, flow.sent, flow.executable), (5, 7, None));

        assert!(decode(&key[1..], &value).is_none());
        key[22] = 2;
        assert!(decode(&key, &value).is_none());
    }
}
