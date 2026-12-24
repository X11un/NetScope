//! Text shown to the user.

use crate::lang::{decimal, tr};
use std::fmt::Write;

/// Makes untrusted bytes safe for a terminal: only printable ASCII stays as it
/// is. The result is unambiguous, since a backslash is escaped too.
pub fn escape(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\\' => text.push_str("\\\\"),
            b' '..=b'~' => text.push(char::from(byte)),
            // Writing to a String cannot fail.
            _ => _ = write!(text, "\\x{byte:02x}"),
        }
    }
    text
}

/// Shortens a text of one-column characters to `width` columns.
pub fn shorten(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(width.saturating_sub(1)).collect();
    if width > 0 {
        short.push('…');
    }
    short
}

/// The end of a text too long, where it is being typed.
pub fn end_of(text: &str, width: usize) -> String {
    let hidden = text.chars().count().saturating_sub(width);
    if hidden == 0 {
        return text.to_owned();
    }
    let end = text.chars().skip(hidden + 1);
    std::iter::once('…').chain(end).collect()
}

/// How rates are shown. Volumes are always in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Unit {
    #[default]
    Bytes,
    /// As providers and speed tests count.
    Bits,
}

impl Unit {
    /// How many of this unit make one byte.
    pub fn per_byte(self) -> f64 {
        match self {
            Self::Bytes => 1.0,
            Self::Bits => 8.0,
        }
    }

    /// Columns of the longest rate: "88,3 ko/s" or "88,3 kbit/s".
    pub fn rate_width(self) -> usize {
        match self {
            Self::Bytes => 9,
            Self::Bits => 11,
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::Bytes => Self::Bits,
            Self::Bits => Self::Bytes,
        }
    }
}

/// Three digits, a decimal prefix and `unit`.
fn quantity(amount: f64, unit: &str) -> String {
    const PREFIXES: [&str; 6] = ["k", "M", "G", "T", "P", "E"];
    if amount.round() < 1000.0 {
        return format!("{} {unit}", amount.round());
    }
    let mut value = amount / 1000.0;
    let mut prefix = 0;
    // The rounded value decides, so that "1000 ko" is never shown.
    while value.round() >= 1000.0 && prefix + 1 < PREFIXES.len() {
        value /= 1000.0;
        prefix += 1;
    }
    let decimals = usize::from(value < 99.95);
    decimal(format!("{value:.decimals$} {}{unit}", PREFIXES[prefix]))
}

/// A length of time: "3 h".
pub fn ago(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        3600..172_800 => format!("{} h", seconds / 3600),
        _ => tr!("{} jours", "{} days", seconds / 86_400),
    }
}

/// A size, 7 columns at most: "88,3 ko".
pub fn size(bytes: f64) -> String {
    quantity(bytes, tr("o", "B"))
}

pub fn rate(bytes_per_second: f64, unit: Unit) -> String {
    let name = match unit {
        Unit::Bytes => tr("o/s", "B/s"),
        Unit::Bits => "bit/s",
    };
    quantity(bytes_per_second * unit.per_byte(), name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_bytes_are_escaped() {
        assert_eq!(escape(b"a\\b\n\x9b\xe2\x80\xae"), "a\\\\b\\x0a\\x9b\\xe2\\x80\\xae");
    }

    #[test]
    fn sizes_are_rounded_to_the_right_unit() {
        for (bytes, expected) in [
            (0.0, "0 o"),
            (999.4, "999 o"),
            (999.6, "1,0 ko"),
            (88_340.0, "88,3 ko"),
            (99_960.0, "100 ko"),
            (999_600.0, "1,0 Mo"),
            (4_000_000.0, "4,0 Mo"),
            (18_446_744_073_709_551_615.0, "18,4 Eo"),
        ] {
            assert_eq!(size(bytes), expected);
        }
    }

    #[test]
    fn rates_are_shown_in_bytes_or_bits() {
        assert_eq!(rate(308e6, Unit::Bytes), "308 Mo/s");
        assert_eq!(rate(308e6, Unit::Bits), "2,5 Gbit/s");
        assert_eq!(rate(2.0, Unit::Bits), "16 bit/s");
    }

    #[test]
    fn long_texts_are_shortened() {
        assert_eq!(shorten("abcdef", 4), "abc…");
        assert_eq!(shorten("abcd", 4), "abcd");
        assert_eq!(shorten("abcd", 0), "");
    }
}
