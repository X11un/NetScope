//! Commands without a screen.

use std::io::{self, Write};
use std::thread::sleep;
use std::time::{Duration, Instant};

use netscope_proto::{Request, State as FilterState, Status};
use serde::Serialize;

use crate::link::{self, State};
use crate::programs::{Activity, Program};
use crate::service::{Failure, ask, ask_programs, describe, describe_count, describe_mode};
use crate::text::{Unit, escape, rate, size};
use crate::traffic::Traffic;

#[derive(Serialize)]
struct RatesReport<'a> {
    /// False if a card may be missing.
    complete: bool,
    cards: Vec<CardReport<'a>>,
}

#[derive(Serialize)]
struct CardReport<'a> {
    index: u32,
    /// Bytes other than printable ASCII are written `\xNN`.
    name: &'a str,
    state: &'static str,
    /// Null if the card appeared during the measure.
    received_bytes_per_second: Option<f64>,
    sent_bytes_per_second: Option<f64>,
    received_bytes: u64,
    sent_bytes: u64,
}

/// Measures during one second. Returns whether the result is complete.
pub fn rates(json: bool) -> io::Result<bool> {
    let mut traffic = Traffic::default();
    let mut read = || {
        let links = link::read().map_err(|error| io::Error::other(error.to_string()))?;
        traffic.update(links.list, Instant::now());
        io::Result::Ok(links.complete)
    };
    read()?;
    sleep(Duration::from_secs(1));
    let complete = read()?;

    let mut out = Vec::new();
    if json {
        let cards = traffic.cards().iter().map(|card| CardReport {
            index: card.link.index,
            name: &card.link.name,
            state: match card.link.state {
                State::Connected => "connected",
                State::NoSignal => "no_signal",
                State::Disabled => "disabled",
            },
            received_bytes_per_second: card.received.current(),
            sent_bytes_per_second: card.sent.current(),
            received_bytes: card.link.received,
            sent_bytes: card.link.sent,
        });
        serde_json::to_writer_pretty(&mut out, &RatesReport { complete, cards: cards.collect() })?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "{:<16} {:>11} {:>11} {:>11} {:>11}",
            "CARTE", "RÉCEPTION", "ENVOI", "TOTAL REÇU", "TOTAL ENV."
        )?;
        for card in traffic.cards() {
            let show = |value: Option<f64>| {
                value.map_or_else(|| "—".into(), |value| rate(value, Unit::Bytes))
            };
            let [received, sent] = [card.link.received, card.link.sent].map(|n| size(n as f64));
            writeln!(
                out,
                "{:<16} {:>11} {:>11} {received:>11} {sent:>11}",
                card.link.name,
                show(card.received.current()),
                show(card.sent.current()),
            )?;
        }
    }
    io::stdout().write_all(&out)?;
    Ok(complete)
}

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
    if matches!(filter.state, FilterState::Trial { .. }) {
        writeln!(out, "Pour le garder : netscope confirmer")?;
    }
    Ok(())
}

fn failed(failure: &Failure) -> io::Error {
    io::Error::other(failure.to_string())
}

/// Sends `request` and shows the filter.
pub fn filter(request: &Request, json: bool) -> io::Result<bool> {
    let status = ask(request).map_err(|failure| failed(&failure))?;
    if json {
        writeln!(io::stdout(), "{}", serde_json::to_string_pretty(&status)?)?;
    } else {
        tell(&status)?;
    }
    Ok(true)
}

pub fn confirm() -> io::Result<bool> {
    let status = ask(&Request::Status {}).map_err(|failure| failed(&failure))?;
    match status.filter {
        Some(filter) if matches!(filter.state, FilterState::Trial { .. }) => {
            self::filter(&Request::Confirm { id: filter.id }, false)
        }
        _ => Err(io::Error::other("aucun filtre à confirmer")),
    }
}

/// Removes every filter, or says how to do it without the help of the service.
pub fn rescue() -> io::Result<bool> {
    match ask(&Request::Disable {}) {
        Ok(_) => writeln!(io::stdout(), "Tous les filtres de NetScope sont retirés.")?,
        Err(Failure::Absent) => writeln!(io::stdout(), "Service arrêté : aucun filtre actif.")?,
        Err(failure) => {
            return Err(io::Error::other(format!(
                "{failure}\nPour tout retirer sans lui : sudo pkill -KILL -x netscoped"
            )));
        }
    }
    Ok(true)
}

#[derive(Serialize)]
struct ProgramsReport<'a> {
    /// False if some traffic is missing.
    complete: bool,
    programs: &'a [Program],
}

/// Measures during one second. Returns whether the result is complete.
pub fn programs(json: bool) -> io::Result<bool> {
    let mut activity = Activity::default();
    activity.update(ask_programs().map_err(|failure| failed(&failure))?);
    sleep(Duration::from_secs(1));
    activity.update(ask_programs().map_err(|failure| failed(&failure))?);

    let mut out = Vec::new();
    if json {
        let report = ProgramsReport { complete: activity.complete, programs: &activity.programs };
        serde_json::to_writer_pretty(&mut out, &report)?;
        writeln!(out)?;
    } else if activity.programs.is_empty() {
        writeln!(out, "Aucun programme n'a utilisé le réseau pendant la mesure.")?;
    } else {
        let show =
            |value: Option<f64>| value.map_or_else(|| "—".into(), |value| rate(value, Unit::Bytes));
        writeln!(out, "{:<44} {:>11} {:>11}", "PROGRAMME", "RÉCEPTION", "ENVOI")?;
        for program in &activity.programs {
            let volume = &program.volume;
            writeln!(
                out,
                "{:<44} {:>11} {:>11}",
                program.identity.label(),
                show(volume.received_bytes_per_second),
                show(volume.sent_bytes_per_second)
            )?;
            for exchange in &program.peers {
                let volume = &exchange.volume;
                writeln!(
                    out,
                    "  {:<42} {:>11} {:>11}",
                    format!("{} port {}", exchange.peer.address, exchange.peer.port),
                    show(volume.received_bytes_per_second),
                    show(volume.sent_bytes_per_second)
                )?;
            }
        }
    }
    io::stdout().write_all(&out)?;
    Ok(activity.complete)
}
