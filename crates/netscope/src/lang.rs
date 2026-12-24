//! The language of the screen. Each text is written once in French and once in
//! English, side by side, where it is shown.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    French,
    English,
}

#[cfg(test)]
impl Language {
    pub const ALL: [Self; 2] = [Self::French, Self::English];
}

/// French for a French session, else English.
pub fn of_system() -> Language {
    of_locale(["LC_ALL", "LC_MESSAGES", "LANG"].map(|name| std::env::var(name).unwrap_or_default()))
}

/// The first one that is set decides, as for other programs.
fn of_locale(values: [String; 3]) -> Language {
    let locale = values.into_iter().find(|value| !value.is_empty()).unwrap_or_default();
    let language = locale.split(['_', '.', '@']).next();
    if language == Some("fr") { Language::French } else { Language::English }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_locale_that_is_set_decides() {
        for (values, expected) in [
            (["", "", "fr_FR.UTF-8"], Language::French),
            (["", "", "fr"], Language::French),
            (["en_US.UTF-8", "", "fr_FR.UTF-8"], Language::English),
            (["", "fr_CA.UTF-8", "en_US.UTF-8"], Language::French),
            (["C", "", ""], Language::English),
            (["", "", "fry_NL"], Language::English),
            (["", "", ""], Language::English),
        ] {
            assert_eq!(of_locale(values.map(str::to_owned)), expected, "{values:?}");
        }
    }
}
