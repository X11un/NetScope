//! Rates of each program, from the totals counted by the service.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use netscope_proto::{FIRST_HUMAN, Flow, Past, Programs, Protocol};

use crate::lang::tr;
use crate::text::escape;

/// Readings kept to draw the activity of a program.
const RECENT: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Owner {
    User,
    System,
    /// A thread of the kernel itself, such as a network drive.
    Kernel,
}

/// Processes with the same name, file and owner are one program.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    /// Both are already escaped.
    pub name: String,
    pub executable: Option<String>,
    pub owner: Owner,
}

impl Identity {
    fn of(flow: &Flow) -> Self {
        Self {
            name: escape(flow.name.as_bytes()),
            executable: flow.executable.as_ref().map(|name| escape(name.as_bytes())),
            owner: match (&flow.executable, flow.user) {
                (None, _) => Owner::Kernel,
                (Some(_), user) if user < FIRST_HUMAN => Owner::System,
                _ => Owner::User,
            },
        }
    }

    /// The file of the past is a path: its last part is what a flow has.
    pub fn of_past(past: &Past) -> Self {
        let file = past.file.as_ref().map(|file| file.rsplit('/').next().unwrap_or(file));
        Self {
            name: escape(past.name.as_bytes()),
            executable: file.map(|file| escape(file.as_bytes())),
            owner: match file {
                None => Owner::Kernel,
                Some(_) if past.system => Owner::System,
                Some(_) => Owner::User,
            },
        }
    }

    pub fn owner_text(&self) -> &'static str {
        match self.owner {
            Owner::User => "",
            Owner::System => tr("  système", "  system"),
            Owner::Kernel => tr("  noyau", "  kernel"),
        }
    }

    /// "curl", or "backup.py (python3.14)" when the file says something more.
    pub fn label(&self) -> String {
        match &self.executable {
            // The kernel cuts names at 15 bytes.
            Some(file) if !file.starts_with(&self.name) && !self.name.starts_with(file) => {
                format!("{} ({file})", self.name)
            }
            _ => self.name.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Volume {
    /// None until two readings can be compared.
    pub received_bytes_per_second: Option<f64>,
    pub sent_bytes_per_second: Option<f64>,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

impl Volume {
    fn add(&mut self, other: &Self) {
        let sum = |a: Option<f64>, b: Option<f64>| match (a, b) {
            (Some(a), Some(b)) => Some(a + b),
            (a, b) => a.or(b),
        };
        self.received_bytes_per_second =
            sum(self.received_bytes_per_second, other.received_bytes_per_second);
        self.sent_bytes_per_second = sum(self.sent_bytes_per_second, other.sent_bytes_per_second);
        self.received_bytes = self.received_bytes.saturating_add(other.received_bytes);
        self.sent_bytes = self.sent_bytes.saturating_add(other.sent_bytes);
    }

    fn rate(&self) -> f64 {
        self.received_bytes_per_second.unwrap_or(0.0) + self.sent_bytes_per_second.unwrap_or(0.0)
    }

    fn total(&self) -> u64 {
        self.received_bytes.saturating_add(self.sent_bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Peer {
    pub address: IpAddr,
    pub port: u16,
    pub protocol: Protocol,
    /// The port is the one of a service of this machine.
    pub served: bool,
}

#[derive(Debug)]
pub struct Exchange {
    pub peer: Peer,
    pub volume: Volume,
}

#[derive(Debug)]
pub struct Program {
    pub identity: Identity,
    pub processes: Vec<u32>,
    /// The file it runs, as the kernel gave it: not escaped.
    pub path: Option<String>,
    pub volume: Volume,
    pub peers: Vec<Exchange>,
    /// Both directions together, the present first.
    pub recent: VecDeque<f64>,
    /// Recent rate, to sort without lines that jump at each second.
    score: f64,
}

#[derive(Default)]
struct Group {
    processes: Vec<u32>,
    path: Option<String>,
    peers: HashMap<Peer, Volume>,
}

type FlowKey = (u32, String, Peer);

#[derive(Debug, Default)]
pub struct Activity {
    pub programs: Vec<Program>,
    /// False if some traffic is missing.
    pub complete: bool,
    /// Between the last two readings, if they can be compared.
    elapsed: Option<f64>,
    started: u64,
    read: u64,
    totals: HashMap<FlowKey, (u64, u64)>,
}

impl Activity {
    pub fn is_read(&self) -> bool {
        self.read > 0
    }

    /// Seconds since the reading before, and bytes of all programs in this
    /// time, received then sent. None if the last reading cannot be compared.
    pub fn moved(&self) -> Option<(f64, [f64; 2])> {
        let seconds = self.elapsed?;
        let volumes = || self.programs.iter().map(|program| &program.volume);
        let received: f64 = volumes().filter_map(|volume| volume.received_bytes_per_second).sum();
        let sent: f64 = volumes().filter_map(|volume| volume.sent_bytes_per_second).sum();
        Some((seconds, [received * seconds, sent * seconds]))
    }

    pub fn update(&mut self, report: Programs) {
        let comparable = report.started == self.started && report.read > self.read;
        if report.started == self.started && !comparable {
            self.elapsed = None;
            return; // the same reading
        }
        let elapsed = report.read.saturating_sub(self.read) as f64 / 1000.0;
        // A flow that was not there starts from zero, unless it was left out.
        let new_from = (self.complete).then_some((0, 0));
        let mut known: HashMap<Identity, (f64, VecDeque<f64>)> = self
            .programs
            .drain(..)
            .map(|program| (program.identity, (program.score, program.recent)))
            .collect();

        let paths: HashMap<(u32, String), String> =
            report.paths.into_iter().map(|known| ((known.pid, known.name), known.path)).collect();
        let mut totals = HashMap::with_capacity(report.flows.len());
        let mut groups: HashMap<Identity, Group> = HashMap::new();
        for flow in report.flows {
            let peer = Peer {
                address: flow.address,
                port: flow.port,
                protocol: flow.protocol,
                served: flow.served,
            };
            let identity = Identity::of(&flow);
            let path = paths.get(&(flow.pid, flow.name.clone()));
            let key = (flow.pid, flow.name, peer);
            let before = self.totals.get(&key).copied().or(new_from).filter(|_| comparable);
            // A total that went back is another flow: no rate this time.
            let rate = |now: u64, before: Option<u64>| {
                before
                    .and_then(|before| now.checked_sub(before))
                    .map(|bytes| bytes as f64 / elapsed)
            };
            let volume = Volume {
                received_bytes_per_second: rate(flow.received, before.map(|before| before.0)),
                sent_bytes_per_second: rate(flow.sent, before.map(|before| before.1)),
                received_bytes: flow.received,
                sent_bytes: flow.sent,
            };
            totals.insert(key, (flow.received, flow.sent));
            let group = groups.entry(identity).or_default();
            group.processes.push(flow.pid);
            group.peers.entry(peer).or_default().add(&volume);
            if group.path.is_none() {
                group.path = path.cloned();
            }
        }

        self.programs = groups
            .into_iter()
            .map(|(identity, Group { mut processes, path, peers })| {
                processes.sort_unstable();
                processes.dedup();
                let mut peers: Vec<Exchange> =
                    peers.into_iter().map(|(peer, volume)| Exchange { peer, volume }).collect();
                peers.sort_by(|a, b| {
                    let rates = b.volume.rate().total_cmp(&a.volume.rate());
                    let totals = b.volume.total().cmp(&a.volume.total());
                    rates.then(totals).then(a.peer.cmp(&b.peer))
                });
                let mut volume = Volume::default();
                peers.iter().for_each(|exchange| volume.add(&exchange.volume));
                let (score, mut recent) = known.remove(&identity).unwrap_or_default();
                recent.push_front(volume.rate());
                recent.truncate(RECENT);
                let score = score * 0.8 + volume.rate();
                Program { identity, processes, path, volume, peers, recent, score }
            })
            .collect();
        self.programs.sort_by(|a, b| {
            let totals = b.volume.total().cmp(&a.volume.total());
            b.score.total_cmp(&a.score).then(totals).then_with(|| a.identity.cmp(&b.identity))
        });
        self.complete = report.complete;
        self.elapsed = comparable.then_some(elapsed);
        self.started = report.started;
        self.read = report.read;
        self.totals = totals;
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use netscope_proto::ProgramPath;

    pub fn flow(pid: u32, name: &str, address: &str, received: u64) -> Flow {
        Flow {
            pid,
            user: 1000,
            name: name.into(),
            executable: Some(name.into()),
            address: address.parse().unwrap(),
            port: 443,
            protocol: Protocol::Tcp,
            served: false,
            received,
            sent: 0,
        }
    }

    pub fn report(started: u64, read: u64, flows: Vec<Flow>) -> Programs {
        let paths = flows.iter().map(|flow| ProgramPath {
            pid: flow.pid,
            name: flow.name.clone(),
            path: format!("/usr/bin/{}", flow.name),
        });
        Programs { started, read, paths: paths.collect(), flows, complete: true }
    }

    fn rate(activity: &Activity, program: usize) -> Option<f64> {
        activity.programs[program].volume.received_bytes_per_second
    }

    #[test]
    fn rates_use_the_time_between_the_readings() {
        let mut activity = Activity::default();
        activity.update(report(5, 1000, vec![flow(1, "a", "10.0.0.2", 500)]));
        assert_eq!(rate(&activity, 0), None);
        // The new address appeared since: all its bytes count.
        let flows = vec![flow(1, "a", "10.0.0.2", 1500), flow(1, "a", "10.0.0.3", 1000)];
        activity.update(report(5, 3000, flows));
        assert_eq!(rate(&activity, 0), Some(1000.0));
        assert_eq!(activity.programs[0].volume.received_bytes, 2500);
    }

    #[test]
    fn nothing_is_compared_with_another_start_or_a_total_that_went_back() {
        for (started, received) in [(6, 900), (5, 100)] {
            let mut activity = Activity::default();
            activity.update(report(5, 1000, vec![flow(1, "a", "10.0.0.2", 500)]));
            activity.update(report(started, 2000, vec![flow(1, "a", "10.0.0.2", received)]));
            assert_eq!(rate(&activity, 0), None, "{started} {received}");
        }
    }

    #[test]
    fn a_flow_left_out_before_has_no_invented_rate() {
        let mut activity = Activity::default();
        activity.update(Programs { complete: false, ..report(5, 1000, vec![]) });
        activity.update(report(5, 2000, vec![flow(1, "a", "10.0.0.2", 9_000_000)]));
        assert_eq!(rate(&activity, 0), None);
    }

    #[test]
    fn processes_of_one_program_are_added_and_the_busiest_is_first() {
        let mut activity = Activity::default();
        activity.update(report(5, 1000, vec![]));
        activity.update(report(
            5,
            2000,
            vec![
                flow(1, "a", "10.0.0.2", 10),
                flow(2, "b", "10.0.0.2", 30),
                flow(3, "b", "10.0.0.2", 40),
            ],
        ));
        assert_eq!(activity.programs[0].identity.name, "b");
        assert_eq!((rate(&activity, 0), rate(&activity, 1)), (Some(70.0), Some(10.0)));
        assert_eq!(activity.programs[0].processes, [2, 3]);
        assert_eq!(activity.programs[0].peers.len(), 1);
        assert_eq!(activity.programs[0].path.as_deref(), Some("/usr/bin/b"));
    }

    #[test]
    fn labels_are_safe_and_clear() {
        let mut flow = flow(1, "x\x1b[2J", "10.0.0.2", 0);
        flow.executable = Some("python3.14".into());
        assert_eq!(Identity::of(&flow).label(), "x\\x1b[2J (python3.14)");
        flow.name = "NetworkManager-".into();
        flow.executable = Some("NetworkManager-dispatcher".into());
        assert_eq!(Identity::of(&flow).label(), "NetworkManager-");
        flow.executable = None;
        assert_eq!(Identity::of(&flow).owner, Owner::Kernel);
    }
}
