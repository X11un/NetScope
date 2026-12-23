//! Recent rates of each card, computed from the kernel counters.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::link::Link;

/// Seconds kept: a graph shows two of them in each column.
const HISTORY: usize = 600;

/// Bytes per second, one value per second, the present first.
#[derive(Debug, Default)]
pub struct Rates(VecDeque<f64>);

impl Rates {
    pub fn current(&self) -> Option<f64> {
        self.0.front().copied()
    }

    /// Over the last `seconds`, as `maximum`.
    pub fn average(&self, seconds: usize) -> Option<f64> {
        let count = self.0.len().min(seconds);
        (count > 0).then(|| self.0.iter().take(count).sum::<f64>() / count as f64)
    }

    pub fn maximum(&self, seconds: usize) -> Option<f64> {
        self.0.iter().take(seconds).copied().reduce(f64::max)
    }

    /// The rate `age` seconds ago, if it was measured.
    pub fn at(&self, age: usize) -> Option<f64> {
        self.0.get(age).copied()
    }

    /// A late reading only tells the mean of the time it covers: every second
    /// of this time gets it.
    fn add(&mut self, bytes: u64, elapsed: f64) {
        let seconds = (1..HISTORY).find(|&n| elapsed < n as f64 + 0.5).unwrap_or(HISTORY);
        for _ in 0..seconds {
            self.0.push_front(bytes as f64 / elapsed);
        }
        self.0.truncate(HISTORY);
    }
}

#[derive(Debug)]
pub struct Card {
    pub link: Link,
    pub received: Rates,
    pub sent: Rates,
}

#[derive(Debug, Default)]
pub struct Traffic {
    cards: Vec<Card>,
    read_at: Option<Instant>,
}

impl Traffic {
    pub fn cards(&self) -> &[Card] {
        &self.cards
    }

    /// Takes a reading made at `now`, on the monotonic clock.
    pub fn update(&mut self, links: Vec<Link>, now: Instant) {
        let elapsed = match self.read_at {
            Some(before) if now <= before => return,
            Some(before) => now.duration_since(before).as_secs_f64(),
            None => 0.0,
        };
        let mut previous: HashMap<u32, Card> =
            self.cards.drain(..).map(|card| (card.link.index, card)).collect();
        for link in links {
            // The kernel can give an index again, and a card created again
            // counts from zero: in both cases the history is not its own.
            let known = previous.remove(&link.index).filter(|card| {
                card.link.name == link.name
                    && card.link.received <= link.received
                    && card.link.sent <= link.sent
            });
            let card = match known {
                Some(mut card) => {
                    card.received.add(link.received - card.link.received, elapsed);
                    card.sent.add(link.sent - card.link.sent, elapsed);
                    card.link = link;
                    card
                }
                None => Card { link, received: Rates::default(), sent: Rates::default() },
            };
            self.cards.push(card);
        }
        self.read_at = Some(now);
    }

    /// The card to show first: the one that carried the most traffic.
    pub fn main_card(&self) -> Option<u32> {
        self.cards
            .iter()
            .max_by_key(|card| {
                let link = &card.link;
                let usable = link.state == crate::link::State::Connected;
                (!link.loopback, usable, link.received.saturating_add(link.sent))
            })
            .map(|card| card.link.index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::State;
    use std::time::Duration;

    fn link(index: u32, name: &str, received: u64) -> Link {
        Link {
            index,
            name: name.into(),
            state: State::Connected,
            loopback: name == "lo",
            received,
            sent: 0,
        }
    }

    /// Feeds one card with `(milliseconds, name, received)` readings.
    fn history(readings: &[(u64, &str, u64)]) -> Vec<f64> {
        let start = Instant::now();
        let mut traffic = Traffic::default();
        for &(at, name, received) in readings {
            traffic.update(vec![link(1, name, received)], start + Duration::from_millis(at));
        }
        traffic.cards[0].received.0.iter().copied().collect()
    }

    #[test]
    fn the_real_elapsed_time_is_used() {
        assert!(history(&[(0, "a", 0)]).is_empty());
        assert_eq!(history(&[(0, "a", 0), (1250, "a", 1000)]), [800.0]);
        assert_eq!(history(&[(0, "a", 0), (1000, "a", 10), (2000, "a", 30)]), [20.0, 10.0]);
    }

    #[test]
    fn a_late_reading_fills_the_seconds_it_covers() {
        assert_eq!(history(&[(0, "a", 0), (3000, "a", 300)]), [100.0; 3]);
        assert_eq!(history(&[(0, "a", 0), (3_600_000, "a", 3600)]), [1.0; HISTORY]);
    }

    #[test]
    fn the_history_restarts_when_the_card_is_not_the_same() {
        let before = [(0, "a", 500), (1000, "a", 600)];
        for third in [(2000, "a", 10), (2000, "b", 700)] {
            assert!(history(&[before[0], before[1], third]).is_empty());
        }
    }

    #[test]
    fn a_card_that_leaves_is_forgotten() {
        let start = Instant::now();
        let mut traffic = Traffic::default();
        for (second, links) in
            [vec![link(1, "a", 5)], vec![], vec![link(1, "a", 9)]].into_iter().enumerate()
        {
            traffic.update(links, start + Duration::from_secs(second as u64));
        }
        assert_eq!(traffic.cards[0].received.current(), None);
    }

    #[test]
    fn the_main_card_is_not_the_loopback() {
        let mut traffic = Traffic::default();
        traffic.update(vec![link(1, "lo", 900), link(2, "a", 5), link(3, "b", 7)], Instant::now());
        assert_eq!(traffic.main_card(), Some(3));
    }
}
