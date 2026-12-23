//! The real program in a real terminal, which goes away.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

/// A new terminal with the screen of NetScope in it.
fn start() -> (File, Child) {
    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
    grantpt(&ours).unwrap();
    unlockpt(&ours).unwrap();
    let name = ptsname(&ours, Vec::new()).unwrap();
    let theirs = OpenOptions::new().read(true).write(true).open(name.to_str().unwrap()).unwrap();
    // It becomes the terminal of the program, which gets its signals.
    let child = Command::new("setsid")
        .args(["--ctty", env!("CARGO_BIN_EXE_netscope")])
        .stdin(theirs.try_clone().unwrap())
        .stdout(theirs.try_clone().unwrap())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(theirs);
    let mut ours = File::from(ours);
    let mut text = [0; 4096];
    assert!(ours.read(&mut text).unwrap() > 0);
    (ours, child)
}

/// A program that stays would use a whole processor for ever.
#[test]
fn closing_the_window_ends_the_program() {
    for wait in [100, 370, 640] {
        let (terminal, mut child) = start();
        std::thread::sleep(Duration::from_millis(wait));
        assert!(child.try_wait().unwrap().is_none(), "it ended by itself");
        drop(terminal);
        let limit = Instant::now() + Duration::from_secs(4);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > limit {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("still running after the terminal was closed");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
