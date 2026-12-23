//! Slow readings, made in their own thread so that the screen never waits.

use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

pub struct Task<T> {
    running: Option<Receiver<T>>,
    /// The last result, and when it came.
    pub last: Option<(Instant, T)>,
}

impl<T> Default for Task<T> {
    fn default() -> Self {
        Self { running: None, last: None }
    }
}

impl<T: Send + 'static> Task<T> {
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    pub fn is_older(&self, age: Duration) -> bool {
        self.last.as_ref().is_none_or(|(at, _)| at.elapsed() >= age)
    }

    /// Never two at once.
    pub fn start(&mut self, work: fn() -> T) {
        if self.running.is_none() {
            let (sender, receiver) = channel();
            let thread = thread::Builder::new().name("reading".into());
            // If it cannot start, the age of the last result will show it.
            if thread.spawn(move || sender.send(work())).is_ok() {
                self.running = Some(receiver);
            }
        }
    }

    /// Returns whether a result came.
    pub fn poll(&mut self) -> bool {
        match self.running.as_ref().map(Receiver::try_recv) {
            None | Some(Err(TryRecvError::Empty)) => false,
            Some(Err(TryRecvError::Disconnected)) => {
                self.running = None;
                false
            }
            Some(Ok(result)) => {
                self.running = None;
                self.last = Some((Instant::now(), result));
                true
            }
        }
    }
}
