//! The rules of the filters: trial, confirmation, cancellation.
//!
//! No input or output here, and the time is given by the caller, so that the
//! rules can be tested without the kernel.

use std::net::IpAddr;
use std::time::Duration;

use netscope_proto::{
    Cause, Filter, Mode, Refusal, Request, Response, State, Status, TRIAL_SECONDS,
};

/// Something that can put a filter in place.
pub trait Kernel {
    type Attached: Attached;

    /// `trial_end` is on the monotonic clock.
    fn attach(
        &mut self,
        card: &str,
        address: IpAddr,
        trial_end: Duration,
    ) -> Result<Self::Attached, Refusal>;
}

/// A filter in place. Dropping it removes it.
pub trait Attached {
    fn mode(&self) -> Mode;
    /// Ends the trial: the filter stays.
    fn confirm(&mut self) -> Result<(), Refusal>;
    fn blocked_packets(&self) -> Option<u64>;
    /// False once the card is gone.
    fn in_place(&self) -> bool;
}

struct Active<A> {
    attached: A,
    /// None once confirmed.
    trial_end: Option<Duration>,
}

pub struct Engine<K: Kernel> {
    kernel: K,
    active: Option<Active<K::Attached>>,
    /// The filter, also kept to be shown once it is off.
    shown: Option<Filter>,
    last_id: u64,
}

impl<K: Kernel> Engine<K> {
    pub fn new(kernel: K) -> Self {
        Self { kernel, active: None, shown: None, last_id: 0 }
    }

    pub fn trial_end(&self) -> Option<Duration> {
        self.active.as_ref().and_then(|active| active.trial_end)
    }

    /// Removes a filter that nobody confirmed in time or whose card is gone.
    /// To call before any decision.
    pub fn refresh(&mut self, now: Duration) {
        let Some(active) = &self.active else { return };
        if active.trial_end.is_some_and(|end| now >= end) {
            self.remove(Cause::NotConfirmed);
        } else if !active.attached.in_place() {
            self.remove(Cause::CardRemoved);
        }
    }

    pub fn answer(&mut self, request: Request, now: Duration) -> Response {
        self.refresh(now);
        let result = match request {
            Request::Status {} => Ok(()),
            Request::Block { address, card } => self.block(address, card, now),
            Request::Confirm { id } => self.confirm(id),
            // Not about filters.
            Request::Programs {} => Err(Refusal::BadRequest),
            Request::Disable {} => {
                self.remove(Cause::Requested);
                Ok(())
            }
        };
        match result {
            Ok(()) => Response::Status(self.status(now)),
            Err(refusal) => Response::Refused(refusal),
        }
    }

    fn block(&mut self, address: IpAddr, card: String, now: Duration) -> Result<(), Refusal> {
        if self.active.is_some() {
            return Err(Refusal::FilterAlreadyOn);
        }
        // ::ffff:10.0.0.2 travels as IPv4.
        let address = address.to_canonical();
        if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
            return Err(Refusal::BadAddress);
        }
        let trial_end = now + Duration::from_secs(TRIAL_SECONDS);
        let attached = self.kernel.attach(&card, address, trial_end)?;
        self.last_id += 1;
        self.shown = Some(Filter {
            id: self.last_id,
            address,
            card,
            mode: attached.mode(),
            state: State::Confirmed, // set by status()
            blocked_packets: None,
        });
        self.active = Some(Active { attached, trial_end: Some(trial_end) });
        Ok(())
    }

    fn confirm(&mut self, id: u64) -> Result<(), Refusal> {
        match (&mut self.active, &self.shown) {
            (Some(active), Some(shown)) if shown.id == id => {
                active.attached.confirm()?;
                active.trial_end = None;
                Ok(())
            }
            _ => Err(Refusal::NothingToConfirm),
        }
    }

    fn remove(&mut self, cause: Cause) {
        if let (Some(active), Some(shown)) = (self.active.take(), &mut self.shown) {
            shown.blocked_packets = active.attached.blocked_packets();
            shown.state = State::Off(cause);
        }
    }

    fn status(&mut self, now: Duration) -> Status {
        if let (Some(active), Some(shown)) = (&self.active, &mut self.shown) {
            shown.blocked_packets = active.attached.blocked_packets();
            shown.state = match active.trial_end {
                Some(end) => {
                    let left = end.saturating_sub(now).as_millis();
                    State::Trial { milliseconds_left: u64::try_from(left).unwrap_or(u64::MAX) }
                }
                None => State::Confirmed,
            };
        }
        Status { filter: self.shown.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Default)]
    struct Fake {
        attached: Rc<Cell<u32>>,
        gone: Rc<Cell<bool>>,
        refuse_confirmation: Rc<Cell<bool>>,
    }

    struct FakeAttached {
        attached: Rc<Cell<u32>>,
        gone: Rc<Cell<bool>>,
        refuse_confirmation: Rc<Cell<bool>>,
    }

    impl Drop for FakeAttached {
        fn drop(&mut self) {
            self.attached.set(self.attached.get() - 1);
        }
    }

    impl Kernel for Fake {
        type Attached = FakeAttached;

        fn attach(&mut self, _: &str, _: IpAddr, _: Duration) -> Result<FakeAttached, Refusal> {
            self.attached.set(self.attached.get() + 1);
            Ok(FakeAttached {
                attached: Rc::clone(&self.attached),
                gone: Rc::clone(&self.gone),
                refuse_confirmation: Rc::clone(&self.refuse_confirmation),
            })
        }
    }

    impl Attached for FakeAttached {
        fn mode(&self) -> Mode {
            Mode::Generic
        }
        fn confirm(&mut self) -> Result<(), Refusal> {
            if self.refuse_confirmation.get() { Err(Refusal::Internal) } else { Ok(()) }
        }
        fn blocked_packets(&self) -> Option<u64> {
            Some(3)
        }
        fn in_place(&self) -> bool {
            !self.gone.get()
        }
    }

    const START: Duration = Duration::from_secs(1000);

    fn after(milliseconds: u64) -> Duration {
        START + Duration::from_millis(milliseconds)
    }

    fn block() -> Request {
        Request::Block { address: "10.0.0.2".parse().unwrap(), card: "veth0".into() }
    }

    fn state(response: Response) -> State {
        match response {
            Response::Status(Status { filter: Some(filter) }) => filter.state,
            other => panic!("no filter: {other:?}"),
        }
    }

    /// An engine with a filter on trial, and what the fake kernel sees.
    fn on_trial() -> (Engine<Fake>, Fake) {
        let fake = Fake::default();
        let seen = Fake {
            attached: Rc::clone(&fake.attached),
            gone: Rc::clone(&fake.gone),
            refuse_confirmation: Rc::clone(&fake.refuse_confirmation),
        };
        let mut engine = Engine::new(fake);
        let first = state(engine.answer(block(), START));
        assert_eq!(first, State::Trial { milliseconds_left: 15_000 });
        assert_eq!(seen.attached.get(), 1);
        (engine, seen)
    }

    #[test]
    fn nothing_is_on_at_the_start() {
        let mut engine = Engine::new(Fake::default());
        let status = Response::Status(Status { filter: None });
        assert_eq!(engine.answer(Request::Status {}, START), status);
        assert_eq!(engine.trial_end(), None);
    }

    #[test]
    fn a_filter_is_removed_without_confirmation() {
        let (mut engine, seen) = on_trial();
        engine.refresh(after(14_999));
        assert_eq!(seen.attached.get(), 1);
        engine.refresh(after(15_000));
        assert_eq!((seen.attached.get(), engine.trial_end()), (0, None));
        let now = state(engine.answer(Request::Status {}, after(15_000)));
        assert_eq!(now, State::Off(Cause::NotConfirmed));
    }

    #[test]
    fn a_confirmed_filter_stays() {
        let (mut engine, seen) = on_trial();
        let confirmed = engine.answer(Request::Confirm { id: 1 }, after(14_999));
        assert_eq!(state(confirmed), State::Confirmed);
        engine.refresh(after(86_400_000));
        assert_eq!(seen.attached.get(), 1);
        engine.answer(Request::Disable {}, after(86_400_000));
        assert_eq!(seen.attached.get(), 0);
    }

    #[test]
    fn a_late_or_wrong_confirmation_is_refused() {
        let (mut engine, seen) = on_trial();
        let refused = Response::Refused(Refusal::NothingToConfirm);
        assert_eq!(engine.answer(Request::Confirm { id: 2 }, after(1)), refused);
        assert_eq!(engine.answer(Request::Confirm { id: 1 }, after(15_000)), refused);
        assert_eq!(seen.attached.get(), 0);
    }

    #[test]
    fn a_confirmation_that_fails_leaves_the_trial_running() {
        let (mut engine, seen) = on_trial();
        seen.refuse_confirmation.set(true);
        let refused = Response::Refused(Refusal::Internal);
        assert_eq!(engine.answer(Request::Confirm { id: 1 }, after(1)), refused);
        engine.refresh(after(15_000));
        assert_eq!(seen.attached.get(), 0);
    }

    #[test]
    fn a_second_filter_does_not_extend_the_trial() {
        let (mut engine, _) = on_trial();
        let refused = Response::Refused(Refusal::FilterAlreadyOn);
        assert_eq!(engine.answer(block(), after(10_000)), refused);
        assert_eq!(engine.trial_end(), Some(after(15_000)));
    }

    #[test]
    fn a_removed_card_is_noticed() {
        let (mut engine, seen) = on_trial();
        seen.gone.set(true);
        let now = state(engine.answer(Request::Status {}, after(1)));
        assert_eq!(now, State::Off(Cause::CardRemoved));
    }

    #[test]
    fn senseless_addresses_are_refused() {
        let mut engine = Engine::new(Fake::default());
        for address in ["0.0.0.0", "127.0.0.1", "::", "::1", "224.0.0.1", "::ffff:127.0.0.1"] {
            let request = Request::Block { address: address.parse().unwrap(), card: "a".into() };
            assert_eq!(engine.answer(request, START), Response::Refused(Refusal::BadAddress));
        }
    }
}
