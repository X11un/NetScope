//! Copies the frames of one card to the user who asked. Nothing is written on
//! the disk here, and nothing stays in the kernel after it.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use libbpf_rs::{Link, Object, RingBuffer, RingBufferBuilder};
use netscope_proto::{Direction, FRAME_HEADER, MAX_CAPTURED, Refusal, missed};

use crate::kernel::{Aligned, attach_tcx, internal, open, read_u64, table};
use crate::server;
use crate::traffic::Place;

static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/capture.bpf.o")));

/// What can wait for a slow client. More stays in the kernel, which then counts
/// the frames that it drops.
const MAX_WAITING: usize = 8 * 1024 * 1024;

pub struct Capture {
    /// First field, so that they are detached before the programs are freed.
    _links: Vec<Link>,
    buffer: RingBuffer<'static>,
    /// Filled by `buffer`.
    received: Rc<RefCell<Vec<u8>>>,
    object: Object,
    missed: u64,
}

impl Capture {
    pub fn start(card: &str) -> Result<Self, Refusal> {
        let place = Place::find(card, Direction::In)?;
        let object =
            open(OBJECT)?.load().map_err(|error| internal("chargement de la capture", error))?;
        let received = Rc::new(RefCell::new(Vec::new()));
        // From the clock of the kernel programs to the one of the calendar.
        let calendar = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let shift = u64::try_from(calendar.saturating_sub(server::now()).as_nanos()).unwrap_or(0);
        let copy = {
            let received = Rc::clone(&received);
            move |frame: &[u8]| {
                if let Some((time, rest)) = frame.split_first_chunk::<8>() {
                    let time = u64::from_ne_bytes(*time).saturating_add(shift);
                    let mut received = received.borrow_mut();
                    received.extend(time.to_ne_bytes());
                    received.extend(rest);
                }
                0
            }
        };
        let buffer = {
            let frames = table(&object, "frames")?;
            let mut builder = RingBufferBuilder::new();
            builder.add(&frames, copy).map_err(|error| internal("lecture des trames", error))?;
            builder.build().map_err(|error| internal("lecture des trames", error))?
        };
        let links = object
            .progs_mut()
            .map(|program| attach_tcx(&program, place.card(), libbpf_sys::BPF_F_AFTER))
            .collect::<Result<_, _>>()?;
        Ok(Self { _links: links, buffer, received, object, missed: 0 })
    }

    /// Adds the new frames to `output`, as many as can wait there.
    pub fn read(&mut self, output: &mut Vec<u8>) {
        const AT_ONCE: usize = 64;
        while output.len() + AT_ONCE * (FRAME_HEADER + MAX_CAPTURED) < MAX_WAITING {
            let count = self.buffer.consume_raw_n(AT_ONCE);
            output.append(&mut self.received.borrow_mut());
            if count <= 0 {
                break;
            }
        }
        let count = read_u64(&self.object, "missed", &[0; 4]).unwrap_or(self.missed);
        if count != self.missed {
            self.missed = count;
            output.extend(missed(count));
        }
    }
}
