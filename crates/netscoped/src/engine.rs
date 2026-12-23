//! The rules of the filters: trial, confirmation, cancellation.
//!
//! No input or output here, and the time is given by the caller, so that the
//! rules can be tested without the kernel.

use std::time::Duration;

use netscope_proto::{
    Cause, Filter, MAX_FILTERS, Mode, Refusal, Request, Response, Rule, State, Status,
    TRIAL_SECONDS,
};

/// What puts the filters in place. A filter is known by its number.
pub trait Kernel {
    /// `trial_end` is on the monotonic clock. On failure, nothing changed.
    fn enable(
        &mut self,
        id: u64,
        rule: &Rule,
        trial_end: Duration,
    ) -> Result<Option<Mode>, Refusal>;
    /// Ends the trial: the filter stays.
    fn confirm(&mut self, id: u64) -> Result<(), Refusal>;
    /// Cannot fail: if needed, it removes other filters with this one.
    fn disable(&mut self, id: u64);
    fn blocked(&self, id: u64) -> Option<u64>;
    /// False once the kernel removed it.
    fn in_place(&self, id: u64) -> bool;
}

enum Condition {
    /// The end of the trial, or None once confirmed.
    On(Option<Duration>),
    Off(Cause),
}

struct Entry {
    id: u64,
    rule: Rule,
    mode: Option<Mode>,
    condition: Condition,
    /// Confirmed at least once: worth keeping when the service stops.
    kept: bool,
    /// Kept when the filter is turned off.
    blocked: Option<u64>,
}

pub struct Engine<K> {
    kernel: K,
    entries: Vec<Entry>,
    last_id: u64,
    /// Whether the kept rules changed since `take_change()`.
    changed: bool,
}

impl<K: Kernel> Engine<K> {
    /// With the rules kept from before, all off. Bad ones are left out.
    pub fn new(kernel: K, rules: Vec<Rule>) -> Self {
        let mut engine = Self { kernel, entries: Vec::new(), last_id: 0, changed: false };
        for rule in rules {
            let known = engine.entries.iter().any(|entry| entry.rule == rule);
            if rule.check().is_ok() && !known && engine.entries.len() < MAX_FILTERS {
                engine.push(rule, Cause::Restarted, true);
            }
        }
        engine
    }

    fn push(&mut self, rule: Rule, cause: Cause, kept: bool) {
        self.last_id += 1;
        self.entries.push(Entry {
            id: self.last_id,
            rule,
            mode: None,
            condition: Condition::Off(cause),
            kept,
            blocked: None,
        });
    }

    /// The rules to keep, if they changed since the last call.
    pub fn take_change(&mut self) -> Option<Vec<&Rule>> {
        if !std::mem::take(&mut self.changed) {
            return None;
        }
        Some(self.entries.iter().filter(|entry| entry.kept).map(|entry| &entry.rule).collect())
    }

    /// The end of the first trial to end.
    pub fn trial_end(&self) -> Option<Duration> {
        let ends = self.entries.iter().filter_map(|entry| match entry.condition {
            Condition::On(end) => end,
            Condition::Off(_) => None,
        });
        ends.min()
    }

    /// Removes the filters that nobody confirmed in time, and notices those
    /// that the kernel removed. To call before any decision.
    pub fn refresh(&mut self, now: Duration) {
        for position in 0..self.entries.len() {
            let entry = &self.entries[position];
            match entry.condition {
                Condition::On(Some(end)) if now >= end => {
                    self.turn_off(position, Cause::NotConfirmed);
                }
                Condition::On(_) if !self.kernel.in_place(entry.id) => {
                    self.turn_off(position, Cause::Lost);
                }
                _ => {}
            }
        }
    }

    pub fn answer(&mut self, request: Request, now: Duration) -> Response {
        self.refresh(now);
        let result = match request {
            Request::Status {} => Ok(()),
            Request::Add { rule } => self.add(rule, now),
            Request::Enable { id } => {
                self.position(id).and_then(|position| self.turn_on(position, now))
            }
            Request::Confirm { id } => self.confirm(id),
            Request::Disable { id } => {
                self.position(id).map(|position| self.turn_off(position, Cause::Requested))
            }
            Request::Delete { id } => self.position(id).map(|position| {
                self.turn_off(position, Cause::Requested);
                self.changed |= self.entries.remove(position).kept;
            }),
            Request::DisableAll {} => {
                for position in 0..self.entries.len() {
                    self.turn_off(position, Cause::Requested);
                }
                Ok(())
            }
            // Not about filters.
            Request::Programs {}
            | Request::History {}
            | Request::ForgetHistory {}
            | Request::Names { .. }
            | Request::Ports {}
            | Request::SetOption { .. }
            | Request::Capture { .. } => Err(Refusal::BadRequest),
        };
        match result {
            Ok(()) => {
                // A removal can take other filters away.
                self.refresh(now);
                Response::Status(self.status(now))
            }
            Err(refusal) => Response::Refused(refusal),
        }
    }

    fn position(&self, id: u64) -> Result<usize, Refusal> {
        self.entries.iter().position(|entry| entry.id == id).ok_or(Refusal::UnknownFilter)
    }

    fn add(&mut self, rule: Rule, now: Duration) -> Result<(), Refusal> {
        rule.check().map_err(|_| Refusal::BadRequest)?;
        if self.entries.iter().any(|entry| entry.rule == rule) {
            return Err(Refusal::AlreadyListed);
        }
        if self.entries.len() >= MAX_FILTERS {
            return Err(Refusal::TooManyFilters);
        }
        self.push(rule, Cause::Requested, false);
        // A filter that never worked is not worth a line.
        self.turn_on(self.entries.len() - 1, now).inspect_err(|_| {
            self.entries.pop();
        })
    }

    fn turn_on(&mut self, position: usize, now: Duration) -> Result<(), Refusal> {
        let entry = &mut self.entries[position];
        // Already on: a trial must not be extended.
        if let Condition::On(_) = entry.condition {
            return Ok(());
        }
        let trial_end = now + Duration::from_secs(TRIAL_SECONDS);
        entry.mode = self.kernel.enable(entry.id, &entry.rule, trial_end)?;
        entry.condition = Condition::On(Some(trial_end));
        Ok(())
    }

    fn confirm(&mut self, id: u64) -> Result<(), Refusal> {
        let position = self.position(id)?;
        let entry = &mut self.entries[position];
        let Condition::On(Some(_)) = entry.condition else {
            return Err(Refusal::NothingToConfirm);
        };
        self.kernel.confirm(id)?;
        entry.condition = Condition::On(None);
        self.changed |= !entry.kept;
        entry.kept = true;
        Ok(())
    }

    fn turn_off(&mut self, position: usize, cause: Cause) {
        let entry = &mut self.entries[position];
        if let Condition::On(_) = entry.condition {
            entry.blocked = self.kernel.blocked(entry.id);
            self.kernel.disable(entry.id);
            entry.condition = Condition::Off(cause);
        }
    }

    fn status(&self, now: Duration) -> Status {
        let filters = self.entries.iter().map(|entry| {
            let (state, blocked) = match entry.condition {
                Condition::Off(cause) => (State::Off(cause), entry.blocked),
                Condition::On(None) => (State::Confirmed, self.kernel.blocked(entry.id)),
                Condition::On(Some(end)) => {
                    let left = end.saturating_sub(now).as_millis();
                    let milliseconds_left = u64::try_from(left).unwrap_or(u64::MAX);
                    (State::Trial { milliseconds_left }, self.kernel.blocked(entry.id))
                }
            };
            Filter { id: entry.id, rule: entry.rule.clone(), mode: entry.mode, state, blocked }
        });
        Status { filters: filters.collect(), ..Status::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Remembers which filters are in place.
    #[derive(Default)]
    struct Fake {
        on: BTreeSet<u64>,
        refuse: bool,
    }

    impl Kernel for Fake {
        fn enable(&mut self, id: u64, _: &Rule, _: Duration) -> Result<Option<Mode>, Refusal> {
            if self.refuse {
                return Err(Refusal::CardInUse);
            }
            assert!(self.on.insert(id));
            Ok(None)
        }
        fn confirm(&mut self, _: u64) -> Result<(), Refusal> {
            if self.refuse { Err(Refusal::Internal) } else { Ok(()) }
        }
        fn disable(&mut self, id: u64) {
            self.on.remove(&id);
        }
        fn blocked(&self, _: u64) -> Option<u64> {
            Some(3)
        }
        fn in_place(&self, id: u64) -> bool {
            self.on.contains(&id)
        }
    }

    const START: Duration = Duration::from_secs(1000);

    fn after(milliseconds: u64) -> Duration {
        START + Duration::from_millis(milliseconds)
    }

    fn add(name: &str) -> Request {
        Request::Add { rule: Rule::Program { path: format!("/{name}") } }
    }

    fn states(response: Response) -> Vec<State> {
        match response {
            Response::Status(status) => status.filters.iter().map(|f| f.state).collect(),
            other => panic!("{other:?}"),
        }
    }

    fn on(engine: &Engine<Fake>) -> Vec<u64> {
        engine.kernel.on.iter().copied().collect()
    }

    /// One filter on trial since START, with the number 1.
    fn on_trial() -> Engine<Fake> {
        let mut engine = Engine::new(Fake::default(), Vec::new());
        assert_eq!(engine.answer(Request::Status {}, START), Response::Status(Status::default()));
        let first = states(engine.answer(add("a"), START));
        assert_eq!(first, [State::Trial { milliseconds_left: 15_000 }]);
        engine
    }

    #[test]
    fn a_filter_is_removed_without_confirmation() {
        let mut engine = on_trial();
        engine.refresh(after(14_999));
        assert_eq!(on(&engine), [1]);
        engine.refresh(after(15_000));
        assert_eq!((on(&engine), engine.trial_end()), (vec![], None));
        let now = states(engine.answer(Request::Status {}, after(15_000)));
        assert_eq!(now, [State::Off(Cause::NotConfirmed)]);
    }

    #[test]
    fn each_filter_has_its_own_trial() {
        let mut engine = on_trial();
        engine.answer(add("b"), after(5_000));
        assert_eq!(engine.trial_end(), Some(after(15_000)));
        engine.answer(Request::Confirm { id: 1 }, after(6_000));
        assert_eq!(engine.trial_end(), Some(after(20_000)));
        engine.refresh(after(20_000));
        assert_eq!(on(&engine), [1]);
        engine.refresh(after(86_400_000));
        assert_eq!(on(&engine), [1]);
    }

    #[test]
    fn turning_on_again_is_a_new_trial_but_never_extends_one() {
        let mut engine = on_trial();
        engine.answer(Request::Enable { id: 1 }, after(10_000));
        assert_eq!(engine.trial_end(), Some(after(15_000)));
        engine.answer(Request::Disable { id: 1 }, after(11_000));
        assert!(on(&engine).is_empty());
        engine.answer(Request::Enable { id: 1 }, after(12_000));
        assert_eq!(engine.trial_end(), Some(after(27_000)));
    }

    #[test]
    fn a_late_or_wrong_confirmation_is_refused() {
        let mut engine = on_trial();
        let refused = Response::Refused(Refusal::UnknownFilter);
        assert_eq!(engine.answer(Request::Confirm { id: 2 }, after(1)), refused);
        let refused = Response::Refused(Refusal::NothingToConfirm);
        assert_eq!(engine.answer(Request::Confirm { id: 1 }, after(15_000)), refused);
        assert!(on(&engine).is_empty());
    }

    #[test]
    fn a_confirmation_that_fails_leaves_the_trial_running() {
        let mut engine = on_trial();
        engine.kernel.refuse = true;
        let refused = Response::Refused(Refusal::Internal);
        assert_eq!(engine.answer(Request::Confirm { id: 1 }, after(1)), refused);
        engine.refresh(after(15_000));
        assert!(on(&engine).is_empty());
    }

    #[test]
    fn the_rescue_and_the_deletion_remove_from_the_kernel() {
        let mut engine = on_trial();
        engine.answer(add("b"), START);
        engine.answer(add("c"), START);
        engine.answer(Request::Confirm { id: 2 }, START);
        assert_eq!(states(engine.answer(Request::Delete { id: 1 }, START)).len(), 2);
        assert_eq!(on(&engine), [2, 3]);
        let off = State::Off(Cause::Requested);
        assert_eq!(states(engine.answer(Request::DisableAll {}, START)), [off, off]);
        assert!(on(&engine).is_empty());
        // A number is never given again: an old screen cannot confirm it.
        engine.answer(Request::Delete { id: 3 }, START);
        engine.answer(add("d"), START);
        assert_eq!(on(&engine), [4]);
    }

    #[test]
    fn a_filter_lost_by_the_kernel_is_noticed() {
        let mut engine = on_trial();
        engine.kernel.on.clear();
        let now = states(engine.answer(Request::Status {}, after(1)));
        assert_eq!(now, [State::Off(Cause::Lost)]);
    }

    #[test]
    fn only_confirmed_filters_are_kept_and_they_come_back_off() {
        let rule = |name: &str| Rule::Program { path: format!("/{name}") };
        let mut engine = on_trial();
        engine.answer(add("b"), START);
        assert_eq!(engine.take_change(), None);
        engine.answer(Request::Confirm { id: 2 }, START);
        assert_eq!(engine.take_change(), Some(vec![&rule("b")]));
        // Turned off, it is still worth keeping.
        engine.answer(Request::DisableAll {}, START);
        assert_eq!(engine.take_change(), None);
        engine.answer(Request::Delete { id: 2 }, START);
        assert_eq!(engine.take_change(), Some(vec![]));

        let bad = Rule::Program { path: "relative".into() };
        let mut rules = vec![rule("a"), bad, rule("a"), rule("b")];
        let mut engine = Engine::new(Fake::default(), rules.clone());
        let restarted = State::Off(Cause::Restarted);
        assert_eq!(states(engine.answer(Request::Status {}, START)), [restarted, restarted]);
        assert!(on(&engine).is_empty());
        // Turned on again, it is on trial as any other.
        engine.answer(Request::Enable { id: 2 }, START);
        assert_eq!(engine.trial_end(), Some(after(15_000)));

        rules.extend((0..100).map(|i| rule(&i.to_string())));
        assert_eq!(Engine::new(Fake::default(), rules).entries.len(), MAX_FILTERS);
    }

    #[test]
    fn the_list_is_bounded_without_doubles_or_failures() {
        let mut engine = on_trial();
        let refused = Response::Refused(Refusal::AlreadyListed);
        assert_eq!(engine.answer(add("a"), START), refused);
        engine.kernel.refuse = true;
        assert_eq!(engine.answer(add("b"), START), Response::Refused(Refusal::CardInUse));
        engine.kernel.refuse = false;
        for i in 1..MAX_FILTERS {
            assert_eq!(states(engine.answer(add(&i.to_string()), START)).len(), i + 1);
        }
        let refused = Response::Refused(Refusal::TooManyFilters);
        assert_eq!(engine.answer(add("more"), START), refused);
        let bad = Request::Add { rule: Rule::Program { path: "relative".into() } };
        assert_eq!(engine.answer(bad, START), Response::Refused(Refusal::BadRequest));
    }
}
