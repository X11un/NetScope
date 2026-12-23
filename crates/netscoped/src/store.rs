//! Keeps the confirmed filters, and the history, each in a file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;

/// More than MAX_PAST programs with the longest names.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

fn parse<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    let mut text = Vec::new();
    File::open(path)?.take(MAX_BYTES).read_to_end(&mut text)?;
    Ok(serde_json::from_slice(&text)?)
}

/// Empty if there is no file, or a bad one: this must not stop the service.
pub fn read<T: DeserializeOwned + Default>(path: &Path) -> T {
    parse(path).unwrap_or_else(|error| {
        if error.kind() != ErrorKind::NotFound {
            // Set aside, as the next writing would erase it.
            let aside = path.with_extension("illisible");
            let kept = fs::rename(path, &aside).is_ok();
            eprintln!("netscoped : fichier {} illisible : {error}", path.display());
            if kept {
                eprintln!("netscoped : gardée sous {}", aside.display());
            }
        }
        T::default()
    })
}

/// Removes the file, and what `read` set aside.
pub fn forget(path: &Path) {
    // Nothing to do for one that is not there.
    _ = fs::remove_file(path);
    _ = fs::remove_file(path.with_extension("illisible"));
}

/// The old file stays whole until the new one is.
pub fn write(path: &Path, content: &impl Serialize) -> io::Result<()> {
    let next = path.with_extension("nouveau");
    // Only for the service, wherever the directory is.
    let mut file =
        OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&next)?;
    file.write_all(&serde_json::to_vec(content)?)?;
    file.sync_data()?;
    fs::rename(next, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscope_proto::Rule;

    #[test]
    fn a_list_is_found_again_and_a_bad_one_is_set_aside() {
        let directory = std::env::temp_dir().join(format!("netscope-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("liste.json");
        assert_eq!(read::<Vec<Rule>>(&path), []);
        let rule = Rule::Program { path: "/usr/bin/é".into() };
        write(&path, &[&rule]).unwrap();
        assert_eq!(read::<Vec<Rule>>(&path), [rule]);

        fs::write(&path, "[{\"program\":").unwrap();
        assert_eq!(read::<Vec<Rule>>(&path), []);
        assert!(!path.exists() && directory.join("liste.illisible").exists());
        forget(&path);
        assert!(!directory.join("liste.illisible").exists());
        assert!(write(&directory.join("absent/liste.json"), &[0]).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
