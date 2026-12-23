//! The few commands without a screen.

use std::io::{self, Write};
use std::net::IpAddr;

use netscope_proto::{Request, State, Status};

use crate::service::{Failure, ask, describe, describe_count, describe_mode};
use crate::text::escape;

fn tell(status: &Status) -> io::Result<()> {
    let mut out = io::stdout();
    let Some(filter) = &status.filter else {
        return writeln!(out, "Aucun filtre.");
    };
    writeln!(
        out,
        "Bloquer ce qui arrive de {} sur {}\n  {}\n  {}, {}",
        filter.address,
        escape(filter.card.as_bytes()),
        describe(filter.state),
        describe_count(filter.blocked_packets),
        describe_mode(filter.mode),
    )?;
    if matches!(filter.state, State::Trial { .. }) {
        writeln!(out, "Pour le garder : netscope, page Filtres, Entrée")?;
    }
    Ok(())
}

pub fn block(address: IpAddr, card: &str) -> io::Result<()> {
    let request = Request::Block { address, card: card.to_owned() };
    tell(&ask(&request).map_err(|failure| io::Error::other(failure.to_string()))?)
}

/// Removes every filter, or says how to do it without the help of the service.
pub fn rescue() -> io::Result<()> {
    match ask(&Request::Disable {}) {
        Ok(_) => writeln!(io::stdout(), "Tous les filtres de NetScope sont retirés.")?,
        Err(Failure::Absent) => writeln!(io::stdout(), "Service arrêté : aucun filtre actif.")?,
        Err(failure) => {
            return Err(io::Error::other(format!(
                "{failure}\nPour tout retirer sans lui : sudo pkill -KILL -x netscoped"
            )));
        }
    }
    Ok(())
}
