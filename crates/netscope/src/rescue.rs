//! The rescue command, which must work without the screen.

use std::io::{self, Write};

use netscope_proto::Request;

use crate::lang::tr;
use crate::service::{Failure, ask};

/// Turns every filter off, or says how to do it without the help of the service.
pub fn run() -> io::Result<()> {
    match ask(&Request::DisableAll {}) {
        Ok(_) => writeln!(
            io::stdout(),
            "{}",
            tr("Tous les filtres de NetScope sont désactivés.", "All NetScope filters are off.")
        ),
        Err(Failure::Absent) => writeln!(
            io::stdout(),
            "{}",
            tr("Service arrêté : aucun filtre actif.", "Service stopped: no active filter.")
        ),
        Err(failure) => Err(io::Error::other(tr!(
            "{failure}\nPour tout retirer sans lui : sudo pkill -KILL -x netscoped",
            "{failure}\nTo remove everything without it: sudo pkill -KILL -x netscoped"
        ))),
    }
}
