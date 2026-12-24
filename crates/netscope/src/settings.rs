//! What the user prefers on the screen. Kept by the interface, in the home
//! directory: the service has nothing to do with it.

use crate::lang::{Language, tr};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    Night,
    /// For a terminal with a light background.
    Light,
    Forest,
    /// Colours only for states.
    Plain,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// None follows the system.
    pub language: Option<Language>,
    pub theme: Theme,
    /// Where captures are saved, as typed. Empty for the home directory.
    pub folder: String,
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|home| home.is_absolute())
}

fn file() -> Option<PathBuf> {
    let set = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let directory = set.filter(|path| path.is_absolute()).or_else(|| Some(home()?.join(".config")));
    Some(directory?.join("netscope").join("settings.json"))
}

fn folder(text: &str, home: Option<PathBuf>) -> Result<PathBuf, String> {
    let missing = || tr("dossier personnel inconnu", "unknown home folder").to_owned();
    let path = match text.strip_prefix('~') {
        None if text.is_empty() => home.ok_or_else(missing)?,
        Some("") => home.ok_or_else(missing)?,
        Some(rest) if rest.starts_with('/') => {
            home.ok_or_else(missing)?.join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(text),
    };
    if !path.is_absolute() {
        return Err(tr("commencez par / ou par ~/", "start with / or ~/").into());
    }
    if !path.is_dir() {
        return Err(tr("ce dossier n'existe pas", "this folder does not exist").into());
    }
    Ok(path)
}

impl Settings {
    /// A file that is missing or damaged gives the usual ones.
    pub fn read() -> Self {
        let read = || serde_json::from_slice(&fs::read(file()?).ok()?).ok();
        read().unwrap_or_default()
    }

    pub fn write(&self) -> io::Result<()> {
        let path = file().ok_or_else(|| {
            io::Error::other(tr("dossier personnel inconnu", "unknown home folder"))
        })?;
        self.write_to(&path)
    }

    /// Never leaves half a file.
    fn write_to(&self, path: &Path) -> io::Result<()> {
        if let Some(directory) = path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(directory)?;
        }
        let next = path.with_extension("new");
        fs::write(&next, serde_json::to_vec_pretty(self)?)?;
        fs::rename(next, path)
    }

    /// Where captures go. It is looked at each time: a disk can go away.
    pub fn folder(&self) -> Result<PathBuf, String> {
        folder(&self.folder, home())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_must_exist_and_be_clear() {
        let home = std::env::temp_dir();
        let of = |text: &str| folder(text, Some(home.clone()));
        assert_eq!(of("").unwrap(), home);
        assert_eq!(of("~").unwrap(), home);
        assert_eq!(of("~//").unwrap(), home.join(""));
        assert_eq!(of("/usr").unwrap(), Path::new("/usr"));
        for text in ["usr", "~usr", "/usr/absent", "/etc/passwd"] {
            assert!(of(text).is_err(), "{text}");
        }
        assert!(folder("", None).is_err());
    }

    #[test]
    fn settings_come_back_as_they_were() {
        let directory = std::env::temp_dir().join(format!("netscope-{}", std::process::id()));
        let path = directory.join("a").join("settings.json");
        let settings = Settings {
            language: Some(Language::English),
            theme: Theme::Forest,
            folder: "~/x".into(),
        };
        settings.write_to(&path).unwrap();
        settings.write_to(&path).unwrap();
        let back: Settings = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(back, settings);
        fs::remove_dir_all(directory).unwrap();
        // From another version.
        assert_eq!(serde_json::from_str::<Settings>("{}").unwrap(), Settings::default());
    }
}
