//! A capture in progress, the frames kept, and the file that holds them.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::thread;
use std::time::Duration;

use netscope_proto::{Frame, Item, Request, Response, next_item};

use crate::lang::tr;
use crate::service::{Failure, open};

/// Most frames kept, and most bytes: the oldest ones leave first.
pub const MAX_KEPT: usize = 50_000;
const MAX_BYTES: usize = 64_000_000;

enum News {
    Started,
    Items(Vec<Item>),
    Ended(Failure),
}

/// Dropping it ends the capture, in the service too.
struct Running {
    news: Receiver<News>,
    stop: Arc<AtomicBool>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn receive(card: String, news: &SyncSender<News>, stop: &AtomicBool) -> Result<(), Failure> {
    /// To notice that it must stop.
    const PATIENCE: Duration = Duration::from_millis(200);
    let (response, mut reader) = open(&Request::Capture { card })?;
    match response {
        Response::Capturing => {}
        Response::Refused(refusal) => return Err(Failure::Refused(refusal)),
        _ => return Err(Failure::Silent),
    }
    reader.get_ref().set_read_timeout(Some(PATIENCE)).map_err(|_| Failure::Silent)?;
    if news.send(News::Started).is_err() {
        return Ok(());
    }
    let mut waiting = Vec::new();
    let mut buffer = vec![0; 256 * 1024];
    while !stop.load(Ordering::Relaxed) {
        match reader.read(&mut buffer) {
            Ok(0) => return Err(Failure::Absent),
            Ok(count) => waiting.extend_from_slice(&buffer[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Err(Failure::Silent),
        }
        let mut rest = waiting.as_slice();
        let mut items = Vec::new();
        while let Some(item) = next_item(&mut rest).map_err(|_| Failure::Silent)? {
            items.push(item);
        }
        let used = waiting.len() - rest.len();
        waiting.drain(..used);
        // Waits if the screen is late: the kernel then counts what it drops.
        if !items.is_empty() && news.send(News::Items(items)).is_err() {
            return Ok(());
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct Capture {
    running: Option<Running>,
    started: bool,
    pub failure: Option<Failure>,
    pub card: String,
    frames: VecDeque<Arc<Frame>>,
    bytes: usize,
    /// Number of the first frame kept: how many are forgotten.
    pub first: u64,
    /// Time of the very first frame.
    pub origin: u64,
    /// That the kernel had to drop.
    pub missed: u64,
}

impl Capture {
    pub fn start(&mut self, card: &str) {
        self.clear();
        self.card = card.to_owned();
        let (sender, news) = sync_channel(16);
        let stop = Arc::new(AtomicBool::new(false));
        let work = {
            let (card, stop) = (card.to_owned(), Arc::clone(&stop));
            move || {
                if let Err(failure) = receive(card, &sender, &stop) {
                    // If nobody listens, nobody wants to know.
                    _ = sender.send(News::Ended(failure));
                }
            }
        };
        self.failure = None;
        self.started = false;
        match thread::Builder::new().name("capture".into()).spawn(work) {
            Ok(_) => self.running = Some(Running { news, stop }),
            Err(_) => self.failure = Some(Failure::Silent),
        }
    }

    pub fn stop(&mut self) {
        self.running = None;
    }

    pub fn clear(&mut self) {
        self.frames.clear();
        (self.bytes, self.first, self.missed) = (0, 0, 0);
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// The service agreed: frames can come.
    pub fn is_started(&self) -> bool {
        self.is_running() && self.started
    }

    fn keep(&mut self, frame: Frame) {
        if self.end() == 0 {
            self.origin = frame.time;
        }
        self.bytes += frame.bytes.len();
        self.frames.push_back(Arc::new(frame));
        while self.frames.len() > MAX_KEPT || self.bytes > MAX_BYTES {
            let Some(old) = self.frames.pop_front() else { break };
            self.bytes -= old.bytes.len();
            self.first += 1;
        }
    }

    /// Takes what came. Returns whether something changed.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        // What comes meanwhile is for the next time.
        for _ in 0..16 {
            let Some(running) = &self.running else { break };
            match running.news.try_recv() {
                Ok(News::Started) => self.started = true,
                Ok(News::Items(items)) => {
                    for item in items {
                        match item {
                            Item::Frame(frame) => self.keep(frame),
                            Item::Missed(count) => self.missed = count,
                        }
                    }
                }
                Ok(News::Ended(failure)) => {
                    self.failure = Some(failure);
                    self.running = None;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.running = None,
            }
            changed = true;
        }
        changed
    }

    /// One after the last frame.
    pub fn end(&self) -> u64 {
        self.first + self.frames.len() as u64
    }

    /// By its number, which never changes.
    pub fn get(&self, number: u64) -> Option<&Arc<Frame>> {
        self.frames.get(usize::try_from(number.checked_sub(self.first)?).ok()?)
    }
}

/// The format of Wireshark and tcpdump, with nanoseconds.
fn write_pcap(output: &mut impl Write, frames: &[Arc<Frame>]) -> io::Result<()> {
    const MAGIC: u32 = 0xa1b2_3c4d;
    const ETHERNET: u32 = 1;
    const LONGEST: u32 = 262_144;
    const SECOND: u64 = 1_000_000_000;
    output.write_all(&MAGIC.to_ne_bytes())?;
    output.write_all(&[2u16.to_ne_bytes(), 4u16.to_ne_bytes()].concat())?;
    output.write_all(&[0u32, 0, LONGEST, ETHERNET].map(u32::to_ne_bytes).concat())?;
    for frame in frames {
        let captured = u32::try_from(frame.bytes.len()).unwrap_or(u32::MAX);
        let part = |time: u64| u32::try_from(time).unwrap_or(u32::MAX);
        let header = [part(frame.time / SECOND), part(frame.time % SECOND), captured, frame.length];
        output.write_all(&header.map(u32::to_ne_bytes).concat())?;
        output.write_all(&frame.bytes)?;
    }
    output.flush()
}

/// Writes a new file that only the user can read: a capture can hold secrets.
/// Never replaces one.
fn save(frames: &[Arc<Frame>], folder: &Path) -> io::Result<PathBuf> {
    for number in 1..10_000 {
        let path = folder.join(format!("netscope-{number}.pcap"));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => return write_pcap(&mut BufWriter::new(file), frames).map(|()| path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(tr("trop de fichiers netscope-….pcap", "too many netscope-….pcap files")))
}

/// Writes in its own thread: a disk can be slow.
pub fn save_later(frames: Vec<Arc<Frame>>, folder: PathBuf) -> Receiver<String> {
    let (sender, receiver) = sync_channel(1);
    let work = move || {
        let text = match save(&frames, &folder) {
            Ok(path) => {
                let path = crate::text::escape(path.as_os_str().as_encoded_bytes());
                tr!("{} trames enregistrées dans {path}", "{} frames saved in {path}", frames.len())
            }
            Err(error) => tr!("enregistrement impossible : {error}", "cannot save: {error}"),
        };
        _ = sender.send(text);
    };
    // Without a thread, the receiver is closed at once.
    _ = thread::Builder::new().name("pcap".into()).spawn(work);
    receiver
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn with(frames: Vec<Frame>) -> Capture {
        let mut capture = Capture { card: "carte1".into(), ..Capture::default() };
        frames.into_iter().for_each(|frame| capture.keep(frame));
        capture
    }

    fn frame(time: u64) -> Frame {
        Frame { time, length: 2000, outgoing: false, bytes: vec![1, 2, 3] }
    }

    #[test]
    fn the_oldest_frames_leave_and_numbers_stay() {
        let mut capture = with((0..MAX_KEPT as u64 + 5).map(frame).collect());
        assert_eq!((capture.first, capture.end()), (5, MAX_KEPT as u64 + 5));
        assert_eq!(capture.get(5).unwrap().time, 5);
        assert!(capture.get(4).is_none() && capture.get(capture.end()).is_none());
        capture.clear();
        assert_eq!((capture.end(), capture.bytes), (0, 0));
    }

    #[test]
    fn the_file_has_the_layout_of_pcap() {
        let mut file = Vec::new();
        write_pcap(&mut file, &[Arc::new(frame(3_000_000_007))]).unwrap();
        let word = |at: usize| u32::from_ne_bytes(file[at..at + 4].try_into().unwrap());
        assert_eq!((word(0), word(20)), (0xa1b2_3c4d, 1));
        assert_eq!([24, 28, 32, 36].map(word), [3, 7, 3, 2000]);
        assert_eq!(file[40..], [1, 2, 3]);
    }
}
