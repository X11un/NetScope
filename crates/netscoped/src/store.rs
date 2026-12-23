//! Keeps the confirmed filters in a file, to find them in the list again.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use netscope_proto::Rule;

/// More than MAX_FILTERS of the longest rules.
const MAX_BYTES: u64 = 256 * 1024;

fn parse(path: &Path) -> io::Result<Vec<Rule>> {
    let mut text = Vec::new();
    File::open(path)?.take(MAX_BYTES).read_to_end(&mut text)?;
    Ok(serde_json::from_slice(&text)?)
}

/// Empty if there is no list, or a bad one: this must not stop the service.
pub fn read(path: &Path) -> Vec<Rule> {
    parse(path).unwrap_or_else(|error| {
        if error.kind() != ErrorKind::NotFound {
            // Set aside, as the next writing would erase it.
            let aside = path.with_extension("illisible");
            let kept = fs::rename(path, &aside).is_ok();
            eprintln!("netscoped : liste {} illisible : {error}", path.display());
            if kept {
                eprintln!("netscoped : gardée sous {}", aside.display());
            }
        }
        Vec::new()
    })
}

/// The old list stays whole until the new one is.
pub fn write(path: &Path, rules: &[&Rule]) -> io::Result<()> {
    let next = path.with_extension("nouveau");
    let mut file = File::create(&next)?;
    file.write_all(&serde_json::to_vec(rules)?)?;
    file.sync_data()?;
    fs::rename(next, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_found_again_and_a_bad_one_is_set_aside() {
        let directory = std::env::temp_dir().join(format!("netscope-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("liste.json");
        assert_eq!(read(&path), []);
        let rule = Rule::Program { path: "/usr/bin/é".into() };
        write(&path, &[&rule]).unwrap();
        assert_eq!(read(&path), [rule]);

        fs::write(&path, "[{\"program\":").unwrap();
        assert_eq!(read(&path), []);
        assert!(!path.exists() && directory.join("liste.illisible").exists());
        assert!(write(&directory.join("absent/liste.json"), &[]).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
