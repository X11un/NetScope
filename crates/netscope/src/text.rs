//! Text shown to the user.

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

/// A size in decimal units, 7 columns at most: "88,3 ko".
pub fn size(bytes: f64) -> String {
    const UNITS: [&str; 6] = ["ko", "Mo", "Go", "To", "Po", "Eo"];
    if bytes.round() < 1000.0 {
        return format!("{} o", bytes.round());
    }
    let mut value = bytes / 1000.0;
    let mut unit = 0;
    // The rounded value decides, so that "1000 ko" is never shown.
    while value.round() >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    let decimals = usize::from(value < 99.95);
    format!("{value:.decimals$} {}", UNITS[unit]).replace('.', ",")
}

pub fn rate(bytes_per_second: f64) -> String {
    size(bytes_per_second) + "/s"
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
    fn long_texts_are_shortened() {
        assert_eq!(shorten("abcdef", 4), "abc…");
        assert_eq!(shorten("abcd", 4), "abcd");
        assert_eq!(shorten("abcd", 0), "");
    }
}
