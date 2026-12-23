//! Frames of a capture. After its answer, the service sends them one after the
//! other as bytes, until one side closes the connection.

/// Most bytes kept of each frame. As in bpf/capture.bpf.c.
pub const MAX_CAPTURED: usize = 1536;
/// Time (8 bytes), length (4), bytes captured (2), kind (1), unused (1).
pub const FRAME_HEADER: usize = 16;

const ARRIVED: u8 = 0;
const LEFT: u8 = 1;
const MISSED: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Nanoseconds since 1970.
    pub time: u64,
    /// Of the whole frame; `bytes` can have less.
    pub length: u32,
    pub outgoing: bool,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Frame(Frame),
    /// How many frames could not be sent since the start.
    Missed(u64),
}

pub fn missed(count: u64) -> [u8; FRAME_HEADER] {
    let mut bytes = [0; FRAME_HEADER];
    bytes[..8].copy_from_slice(&count.to_ne_bytes());
    bytes[14] = MISSED;
    bytes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotACapture;

/// Takes the first item out of `bytes`. None if it is not complete, and an
/// error if this cannot be a capture.
pub fn next_item(bytes: &mut &[u8]) -> Result<Option<Item>, NotACapture> {
    let Some((header, rest)) = bytes.split_first_chunk::<FRAME_HEADER>() else { return Ok(None) };
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, kind, _] = *header;
    let time = u64::from_ne_bytes([a, b, c, d, e, f, g, h]);
    let captured = usize::from(u16::from_ne_bytes([m, n]));
    if captured > MAX_CAPTURED || kind > MISSED {
        return Err(NotACapture);
    }
    let Some((content, rest)) = rest.split_at_checked(captured) else { return Ok(None) };
    *bytes = rest;
    Ok(Some(match kind {
        ARRIVED | LEFT => Item::Frame(Frame {
            time,
            length: u32::from_ne_bytes([i, j, k, l]),
            outgoing: kind == LEFT,
            bytes: content.to_vec(),
        }),
        _ => Item::Missed(time),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_read_whole_or_not_at_all() {
        let mut bytes = 5u64.to_ne_bytes().to_vec();
        bytes.extend(900u32.to_ne_bytes());
        bytes.extend(3u16.to_ne_bytes());
        bytes.extend([LEFT, 0, 7, 8, 9]);
        bytes.extend(missed(4));
        for cut in 0..19 {
            assert_eq!(next_item(&mut &bytes[..cut]), Ok(None));
        }
        let mut rest = bytes.as_slice();
        let frame = Frame { time: 5, length: 900, outgoing: true, bytes: vec![7, 8, 9] };
        assert_eq!(next_item(&mut rest), Ok(Some(Item::Frame(frame))));
        assert_eq!(next_item(&mut rest), Ok(Some(Item::Missed(4))));
        assert!(rest.is_empty());
        bytes[13] = 0xff;
        assert_eq!(next_item(&mut bytes.as_slice()), Err(NotACapture));
    }
}
