//! The rescue command, which must work without the screen.

use std::io::{self, Write};

use netscope_proto::Request;

use crate::service::{Failure, ask};

/// Turns every filter off, or says how to do it without the help of the service.
pub fn run() -> io::Result<()> {
    match ask(&Request::DisableAll {}) {
        Ok(_) => writeln!(io::stdout(), "Tous les filtres de NetScope sont désactivés."),
        Err(Failure::Absent) => writeln!(io::stdout(), "Service arrêté : aucun filtre actif."),
        Err(failure) => Err(io::Error::other(format!(
            "{failure}\nPour tout retirer sans lui : sudo pkill -KILL -x netscoped"
        ))),
    }
}
