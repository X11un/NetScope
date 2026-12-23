//! Traffic that the cards carried and that no program explains.
//!
//! The service only counts what goes through the functions it watches. The cards
//! count everything: comparing both shows what would otherwise stay unseen.

/// Received, then sent.
type Bytes = [f64; 2];

/// Weight of a new reading in the rates shown: about ten seconds.
const WEIGHT: f64 = 0.1;
/// Headers and repeated packets.
const OVERHEAD: f64 = 0.10;
/// Acknowledgements of what goes the other way.
const ANSWERS: f64 = 0.05;
/// What a local network always carries for nobody in particular.
const NOISE: f64 = 30_000.0;
/// Bytes can wait in the kernel, 6 MB for one connection, between the card and
/// a slow program; it may even never read them. Such a gap stops growing, and
/// hidden traffic does not: under this limit nothing can be said. With
/// `MEMORY`, less than about 80 kB/s of hidden traffic stays unnoticed.
const DOUBT: f64 = 16_000_000.0;
/// How much of the gap is left after one reading: old ones fade in 5 minutes.
const MEMORY: f64 = 1.0 - 1.0 / 300.0;

#[derive(Debug, Default)]
pub struct Gap {
    rates: Bytes,
    bytes: Bytes,
}

impl Gap {
    /// To call each second or so, with the bytes of the time between.
    pub fn add(&mut self, seconds: f64, cards: Bytes, programs: Bytes) {
        for i in 0..2 {
            let explained =
                programs[i] * (1.0 + OVERHEAD) + programs[1 - i] * ANSWERS + NOISE * seconds;
            let gap = cards[i] - explained;
            self.rates[i] += (gap / seconds - self.rates[i]) * WEIGHT;
            // A program can also be ahead of the card, when it sends.
            self.bytes[i] = (self.bytes[i] * MEMORY + gap).max(-DOUBT);
        }
    }

    /// Bytes per second that are not explained, if it goes on and is more than usual.
    pub fn unexplained(&self) -> Option<Bytes> {
        let gap = [0, 1].map(|i| if self.bytes[i] > DOUBT { self.rates[i].max(0.0) } else { 0.0 });
        gap.iter().any(|&rate| rate > 0.0).then_some(gap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(readings: u32, cards: Bytes, programs: Bytes) -> Option<Bytes> {
        let mut gap = Gap::default();
        (0..readings).for_each(|_| gap.add(1.0, cards, programs));
        gap.unexplained()
    }

    #[test]
    fn a_normal_download_is_explained() {
        // At 300 MB/s: headers of 4.5 %, and acknowledgements.
        assert_eq!(after(900, [313.5e6, 4e6], [300e6, 1e3]), None);
        assert_eq!(after(900, [4e6, 313.5e6], [0.0, 300e6]), None);
        assert_eq!(after(900, [20e3, 5e3], [0.0, 0.0]), None);
    }

    #[test]
    fn hidden_traffic_appears_with_its_direction() {
        let gap = after(60, [1e6, 2e6], [1e6, 0.0]).unwrap();
        assert_eq!(gap[0], 0.0);
        assert!((gap[1] - 1.92e6).abs() < 10e3, "{gap:?}");
        // Slower, or behind a large normal download.
        assert!(after(300, [0.0, 200e3], [0.0, 0.0]).is_some());
        assert!(after(60, [50e6, 3.5e6], [48e6, 0.0]).is_some());
    }

    #[test]
    fn bytes_that_wait_in_the_kernel_raise_no_alarm() {
        // A program reads 6 MB/s; the card first fills a queue of 8 MB, which
        // the program leaves unread when it ends.
        let mut gap = Gap::default();
        for second in 0..60 {
            let card = if second == 0 { 14e6 } else { 6.3e6 };
            gap.add(1.0, [card, 0.0], [6e6, 0.0]);
            assert_eq!(gap.unexplained(), None);
        }
        // Another one writes 4 MB at once, and the card takes its time.
        gap.add(1.0, [0.0, 0.0], [0.0, 4e6]);
        for _ in 0..4 {
            gap.add(1.0, [0.0, 1.05e6], [0.0, 0.0]);
            assert_eq!(gap.unexplained(), None);
        }
    }

    #[test]
    fn the_alarm_stops_with_the_traffic() {
        let mut gap = Gap::default();
        (0..60).for_each(|_| gap.add(1.0, [0.0, 2e6], [0.0, 0.0]));
        assert!(gap.unexplained().is_some());
        (0..60).for_each(|_| gap.add(1.0, [0.0, 0.0], [0.0, 0.0]));
        assert_eq!(gap.unexplained(), None);
    }
}
