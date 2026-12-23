//! Commands without a screen.

use std::io::{self, Write};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::link::{self, State};
use crate::text::{Unit, rate, size};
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
