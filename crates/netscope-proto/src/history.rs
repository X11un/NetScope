//! What each program exchanged, hour by hour and day by day.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const KEPT_HOURS: u32 = 24;
pub const KEPT_DAYS: u32 = 30;
/// Most programs; the traffic of any more is only added up.
pub const MAX_PAST: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    /// When the recording started. All times are in seconds since 1970.
    pub since: u64,
    /// When this was read.
    pub now: u64,
    pub programs: Vec<Past>,
    /// Of the programs that came once the list was full.
    pub others: Usage,
    /// Some traffic could not be counted.
    pub partial: bool,
    /// The service failed to write it: it will be lost when it stops.
    pub unsaved: bool,
}

/// Processes with the same name, file and kind of owner are one program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Past {
    /// Chosen by the program itself: to escape, and not to trust.
    pub name: String,
    /// Its path or, if it is not known, only its name. None for the kernel.
    pub file: Option<String>,
    pub system: bool,
    pub first: u64,
    pub last: u64,
    pub usage: Usage,
}

/// Bytes received, then sent, by number of hour and of day since 1970 (UTC).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub hours: BTreeMap<u32, [u64; 2]>,
    pub days: BTreeMap<u32, [u64; 2]>,
}

/// The number of the hour or of the day that contains `time`.
fn slot(time: u64, seconds: u64) -> u32 {
    u32::try_from(time / seconds).unwrap_or(u32::MAX)
}

pub fn hour(time: u64) -> u32 {
    slot(time, 3600)
}

pub fn day(time: u64) -> u32 {
    slot(time, 86_400)
}

impl Usage {
    pub fn add(&mut self, time: u64, bytes: [u64; 2]) {
        let slots =
            [self.hours.entry(hour(time)).or_default(), self.days.entry(day(time)).or_default()];
        for total in slots {
            *total = [0, 1].map(|i| total[i].saturating_add(bytes[i]));
        }
    }

    /// Forgets what is too old, or later than now if the clock was changed.
    pub fn prune(&mut self, now: u64) {
        let keep = |slot: u32, now: u32, kept: u32| slot <= now && now - slot < kept;
        self.hours.retain(|&slot, _| keep(slot, hour(now), KEPT_HOURS));
        self.days.retain(|&slot, _| keep(slot, day(now), KEPT_DAYS));
    }

    /// Bytes of the last `count` hours, the present first.
    pub fn last_hours(&self, now: u64, count: u32) -> Vec<[u64; 2]> {
        last(&self.hours, hour(now), count)
    }

    pub fn last_days(&self, now: u64, count: u32) -> Vec<[u64; 2]> {
        last(&self.days, day(now), count)
    }
}

fn last(slots: &BTreeMap<u32, [u64; 2]>, now: u32, count: u32) -> Vec<[u64; 2]> {
    let at = |age| now.checked_sub(age).and_then(|slot| slots.get(&slot)).copied();
    (0..count).map(|age| at(age).unwrap_or_default()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_hours_are_forgotten_and_days_stay() {
        let start = 20_000 * 86_400;
        let mut usage = Usage::default();
        usage.add(start, [1, 2]);
        usage.add(start + 3599, [10, 0]);
        usage.add(start + 3600, [100, 0]);
        assert_eq!(usage.last_hours(start + 3600, 3), [[100, 0], [11, 2], [0, 0]]);

        usage.prune(start + 24 * 3600);
        assert_eq!(usage.hours.len(), 1);
        assert_eq!(usage.last_days(start + 86_400, 2), [[0, 0], [111, 2]]);
        usage.prune(start + 30 * 86_400);
        assert_eq!(usage, Usage::default());
        // The clock went back.
        usage.add(start, [1, 1]);
        usage.prune(start - 86_400);
        assert_eq!(usage, Usage::default());
    }
}
