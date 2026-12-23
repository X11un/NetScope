//! Remembers what each program exchanged, for 30 days at most.

use std::collections::HashMap;
use std::mem;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netscope_proto::{
    FIRST_HUMAN, Flow, History, MAX_PAST, Past, ProgramPath, Protocol, Refusal, Usage,
};

use crate::observer::Observer;
use crate::store;

/// Well under the time after which the observer forgets a silent flow.
const PERIOD: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(600);
/// What a sudden power cut can lose.
const SAVE: Duration = Duration::from_secs(300);

type FlowKey = (u32, String, IpAddr, u16, Protocol, bool);
type Key = (String, Option<String>, bool);

fn key(program: &Past) -> Key {
    (program.name.clone(), program.file.clone(), program.system)
}

#[derive(Default)]
struct Ledger {
    past: History,
    /// Position of each program in `past`.
    places: HashMap<Key, usize>,
    /// Totals of the last reading.
    totals: HashMap<FlowKey, [u64; 2]>,
}

impl Ledger {
    fn new(past: History, now: u64) -> Self {
        let mut ledger = Self { past, ..Self::default() };
        if ledger.past.since == 0 {
            ledger.past.since = now;
        }
        // Both are about this run of the service.
        (ledger.past.partial, ledger.past.unsaved) = (false, false);
        ledger.past.programs.truncate(MAX_PAST);
        ledger.prune(now);
        ledger
    }

    fn prune(&mut self, now: u64) {
        self.past.others.prune(now);
        self.past.programs.retain_mut(|program| {
            program.usage.prune(now);
            !program.usage.days.is_empty()
        });
        let programs = self.past.programs.iter().enumerate();
        self.places = programs.map(|(place, program)| (key(program), place)).collect();
    }

    /// Keeps the flows that moved since the last reading, with only the bytes
    /// of this time.
    fn moved(&mut self, flows: Vec<Flow>) -> Vec<Flow> {
        let before = mem::take(&mut self.totals);
        let moved = flows.into_iter().filter_map(|mut flow| {
            let key =
                (flow.pid, flow.name.clone(), flow.address, flow.port, flow.protocol, flow.served);
            let total = [flow.received, flow.sent];
            let old = before.get(&key).copied().unwrap_or_default();
            self.totals.insert(key, total);
            // A total that went back is a new flow with the same key.
            let old = if total[0] < old[0] || total[1] < old[1] { [0; 2] } else { old };
            [flow.received, flow.sent] = [total[0] - old[0], total[1] - old[1]];
            (flow.received > 0 || flow.sent > 0).then_some(flow)
        });
        moved.collect()
    }

    fn add(&mut self, moved: Vec<Flow>, paths: Vec<ProgramPath>, now: u64) {
        let paths: HashMap<(u32, String), String> =
            paths.into_iter().map(|known| ((known.pid, known.name), known.path)).collect();
        for flow in moved {
            let bytes = [flow.received, flow.sent];
            let path = paths.get(&(flow.pid, flow.name.clone())).cloned();
            let key = (flow.name, path.or(flow.executable), flow.user < FIRST_HUMAN);
            let programs = &mut self.past.programs;
            let place = match self.places.get(&key) {
                Some(&place) => place,
                None if programs.len() < MAX_PAST => {
                    let (name, file, system) = key.clone();
                    let usage = Usage::default();
                    programs.push(Past { name, file, system, first: now, last: now, usage });
                    self.places.insert(key, programs.len() - 1);
                    programs.len() - 1
                }
                // A program that changes its name for ever cannot push out the others.
                None => {
                    self.past.others.add(now, bytes);
                    continue;
                }
            };
            programs[place].last = now;
            programs[place].usage.add(now, bytes);
        }
    }
}

pub struct Recorder {
    path: PathBuf,
    ledger: Ledger,
    next_reading: Duration,
    next_save: Duration,
}

fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

impl Recorder {
    pub fn new(path: PathBuf, now: Duration) -> Self {
        let ledger = Ledger::new(store::read(&path), clock());
        Self { path, ledger, next_reading: now, next_save: now + SAVE }
    }

    pub fn wake(&self) -> Duration {
        self.next_reading
    }

    pub fn refresh(&mut self, observer: &mut Observer, now: Duration) {
        if now >= self.next_reading {
            // After a failure, already in the journal, it does not insist.
            let wait = if self.read(observer, now).is_ok() { PERIOD } else { RETRY };
            self.next_reading = now + wait;
        }
        if now >= self.next_save {
            self.next_save = now + SAVE;
            self.save();
        }
    }

    fn read(&mut self, observer: &mut Observer, now: Duration) -> Result<(), Refusal> {
        let (flows, complete) = observer.flows(now)?;
        let moved = self.ledger.moved(flows);
        let paths = observer.paths(&moved)?;
        self.ledger.add(moved, paths, clock());
        self.ledger.past.partial |= !complete;
        Ok(())
    }

    pub fn save(&mut self) {
        self.ledger.prune(clock());
        let result = store::write(&self.path, &self.ledger.past);
        self.ledger.past.unsaved = result.is_err();
        if let Err(error) = result {
            eprintln!("netscoped : historique {} non enregistré : {error}", self.path.display());
        }
    }

    /// Up to this moment.
    pub fn answer(&mut self, observer: &mut Observer, now: Duration) -> History {
        // A failure is in the journal, and the past can still be shown.
        if self.read(observer, now).is_err() {
            self.ledger.past.partial = true;
        }
        History { now: clock(), ..self.ledger.past.clone() }
    }

    pub fn forget(&mut self) {
        // The totals stay: what is already counted must not come back.
        let totals = mem::take(&mut self.ledger.totals);
        self.ledger = Ledger { totals, ..Ledger::new(History::default(), clock()) };
        store::forget_aside(&self.path);
        self.save();
    }

    /// Before the service stops.
    pub fn finish(&mut self, observer: &mut Observer, now: Duration) {
        _ = self.read(observer, now);
        self.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 20_000 * 86_400;

    fn flow(pid: u32, name: &str, received: u64) -> Flow {
        Flow {
            pid,
            user: 1000,
            name: name.into(),
            executable: Some(name.into()),
            address: "10.0.0.2".parse().unwrap(),
            port: 443,
            protocol: Protocol::Tcp,
            served: false,
            received,
            sent: 0,
        }
    }

    fn read(ledger: &mut Ledger, flows: Vec<Flow>, now: u64) {
        let moved = ledger.moved(flows);
        let paths = moved.iter().map(|flow| ProgramPath {
            pid: flow.pid,
            name: flow.name.clone(),
            path: format!("/bin/{}", flow.name),
        });
        let paths = paths.collect();
        ledger.add(moved, paths, now);
    }

    #[test]
    fn bytes_are_counted_once() {
        let mut ledger = Ledger::new(History::default(), NOW);
        // Two processes, then one that ends and one that starts again from zero.
        read(&mut ledger, vec![flow(1, "a", 100), flow(2, "a", 50)], NOW);
        read(&mut ledger, vec![flow(1, "a", 130), flow(2, "a", 50)], NOW + 10);
        read(&mut ledger, vec![flow(1, "a", 20)], NOW + 20);
        read(&mut ledger, vec![flow(1, "a", 20)], NOW + 30);
        let [program] = ledger.past.programs.as_slice() else { panic!("{:?}", ledger.past) };
        assert_eq!(program.usage.last_days(NOW, 1), [[200, 0]]);
        assert_eq!(program.file.as_deref(), Some("/bin/a"));
        assert_eq!((program.first, program.last), (NOW, NOW + 20));
    }

    #[test]
    fn a_full_list_still_counts_and_old_programs_leave() {
        let mut ledger = Ledger::new(History::default(), NOW);
        let many = 0..u32::try_from(MAX_PAST).unwrap() + 3;
        let flows = many.map(|pid| flow(pid, &format!("p{pid}"), 7)).collect();
        read(&mut ledger, flows, NOW);
        assert_eq!(ledger.past.programs.len(), MAX_PAST);
        assert_eq!(ledger.past.others.last_days(NOW, 1), [[21, 0]]);
        // One is still used a month later.
        read(&mut ledger, vec![flow(5, "p5", 8)], NOW + 29 * 86_400);
        let past = mem::take(&mut ledger.past);
        let ledger = Ledger::new(past, NOW + 31 * 86_400);
        assert_eq!(ledger.past.programs.len(), 1);
        assert_eq!((ledger.past.programs[0].name.as_str(), ledger.places.len()), ("p5", 1));
    }
}
