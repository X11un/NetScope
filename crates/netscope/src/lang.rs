//! The language of the screen. Each text is written once in French and once in
//! English, side by side, where it is shown.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    French,
    English,
}

#[cfg(test)]
impl Language {
    pub const ALL: [Self; 2] = [Self::French, Self::English];
}

/// A text of a constant: in French, then in English.
pub type Words = (&'static str, &'static str);

#[cfg(not(test))]
mod current {
    use std::sync::atomic::{AtomicBool, Ordering};

    static ENGLISH: AtomicBool = AtomicBool::new(false);

    pub fn set(english: bool) {
        ENGLISH.store(english, Ordering::Relaxed);
    }

    pub fn is_english() -> bool {
        ENGLISH.load(Ordering::Relaxed)
    }
}

pub use current::is_english;

pub fn set(language: Language) {
    current::set(language == Language::English);
}

pub fn tr(french: &'static str, english: &'static str) -> &'static str {
    if is_english() { english } else { french }
}

pub fn words((french, english): Words) -> &'static str {
    tr(french, english)
}

/// `format!` in the language of the screen.
macro_rules! translated {
    ($french:literal, $english:literal $(, $argument:expr)* $(,)?) => {
        if crate::lang::is_english() {
            format!($english $(, $argument)*)
        } else {
            format!($french $(, $argument)*)
        }
    };
}
pub(crate) use translated as tr;

/// The decimal separator, in a number written with a point.
pub fn decimal(number: String) -> String {
    if is_english() { number } else { number.replace('.', ",") }
}

/// One for each thread, so that tests do not disturb each other.
#[cfg(test)]
mod current {
    use std::cell::Cell;

    thread_local!(static ENGLISH: Cell<bool> = const { Cell::new(false) });

    pub fn set(english: bool) {
        ENGLISH.set(english);
    }

    pub fn is_english() -> bool {
        ENGLISH.get()
    }
}
