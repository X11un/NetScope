//! Page "Réseau": cards, addresses, gateways, routes and name servers.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::theme::{BAD, DIM, GOOD, STRONG, WARNING, frame, page};
use crate::link::{self, Link, State};
use crate::route::{self, Address, MAIN_TABLE, Note, Route};
use crate::task::Task;
use crate::text::escape;

const PERIOD: Duration = Duration::from_secs(2);
const FRESH: Duration = Duration::from_secs(5);

struct Card {
    link: Link,
    /// Megabits per second, as the driver says.
    speed: Option<u32>,
    hardware: Option<String>,
}

struct Snapshot {
    cards: Vec<Card>,
    addresses: Vec<Address>,
    routes: Vec<Route>,
    servers: Vec<String>,
    /// When systemd-resolved stands between.
    behind: Option<Vec<String>>,
    complete: bool,
}

/// What the kernel says of a card in /sys. A name that had to be escaped is
/// simply not found.
fn fact(card: &str, name: &str) -> Option<String> {
    let text = fs::read(format!("/sys/class/net/{card}/{name}")).ok()?;
    Some(escape(text.trim_ascii()))
}

fn read() -> Result<Snapshot, String> {
    let error = |error: crate::netlink::Error| error.to_string();
    let links = link::read().map_err(error)?;
    let (addresses, all_addresses) = route::addresses().map_err(error)?;
    let (mut routes, all_routes) = route::routes().map_err(error)?;
    routes.sort_by_key(|route| {
        let other = !route.to.address().is_ipv4();
        (route.table != MAIN_TABLE, route.table, other, route.to.prefix(), route.metric)
    });
    let cards = links.list.into_iter().map(|link| Card {
        // The kernel says -1 when it does not know.
        speed: fact(&link.name, "speed").and_then(|text| text.parse().ok()).filter(|&n| n > 0),
        hardware: fact(&link.name, "address").filter(|_| !link.loopback),
        link,
    });
    let servers = route::name_servers();
    Ok(Snapshot {
        cards: cards.collect(),
        addresses,
        routes,
        behind: route::servers_behind(&servers),
        servers,
        complete: links.complete && all_addresses && all_routes,
    })
}

#[derive(Default)]
pub struct View {
    task: Task<Result<Snapshot, String>>,
    first: usize,
    /// The first line when the end of the list is shown, set by drawing.
    last_first: Cell<usize>,
}

impl View {
    pub fn work(&mut self, shown: bool) -> bool {
        let changed = self.task.poll();
        if shown && self.task.is_older(PERIOD) {
            self.task.start(read);
        }
        changed
    }

    pub fn scroll(&mut self, down: bool) {
        // From what is really shown, as the window or the list can change.
        let first = self.first.min(self.last_first.get());
        self.first =
            if down { (first + 1).min(self.last_first.get()) } else { first.saturating_sub(1) };
    }

    pub fn draw(&self, target: &mut Frame, area: Rect) {
        let mut text = Vec::new();
        match &self.task.last {
            None => text.push(Line::styled("Lecture…", DIM)),
            Some((_, Err(error))) => {
                text.push(Line::styled(format!("▲ Lecture impossible : {error}."), WARNING));
            }
            Some((at, Ok(snapshot))) => {
                if at.elapsed() > FRESH {
                    let age = at.elapsed().as_secs();
                    text.push(Line::styled(format!("▲ Lu il y a {age} s"), WARNING));
                }
                if !snapshot.complete {
                    text.push(Line::styled("▲ Liste incomplète", WARNING));
                }
                text.extend(lines(snapshot));
            }
        }
        let wanted = u16::try_from(text.len()).unwrap_or(u16::MAX).saturating_add(2);
        let area = page(area);
        let place = Rect { height: wanted.min(area.height), ..area };
        let inside = place.inner(Margin::new(2, 1));
        let height = usize::from(inside.height);
        // The end of the list stays at the bottom.
        self.last_first.set(text.len().saturating_sub(height));
        let first = self.first.min(self.last_first.get());
        let after = text.len().saturating_sub(first + height);
        let mut title = vec![Span::styled("Réseau", STRONG)];
        if first > 0 || after > 0 {
            title.push(Span::styled(format!("  ↑ {first}  ↓ {after} lignes"), DIM));
        }
        target.render_widget(frame(title), place);
        let shown: Vec<Line> = text.into_iter().skip(first).take(height).collect();
        target.render_widget(Paragraph::new(shown), inside);
    }
}

fn speed(megabits: u32) -> String {
    if megabits < 1000 {
        return format!("{megabits} Mbit/s");
    }
    let gigabits = f64::from(megabits) / 1000.0;
    format!("{gigabits} Gbit/s").replace('.', ",")
}

fn row(name: &str, value: String, more: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {name:<12}"), DIM),
        Span::raw(value),
        Span::styled(more, DIM),
    ])
}

fn lines(snapshot: &Snapshot) -> Vec<Line<'static>> {
    let names: HashMap<u32, &str> =
        snapshot.cards.iter().map(|card| (card.link.index, card.link.name.as_str())).collect();
    let name = |index: u32| names.get(&index).map_or("?", |name| name).to_owned();
    let mut addresses: HashMap<u32, Vec<&Address>> = HashMap::new();
    for address in &snapshot.addresses {
        addresses.entry(address.card).or_default().push(address);
    }

    let mut lines = vec![Line::styled("Vers Internet", STRONG)];
    let defaults =
        || snapshot.routes.iter().filter(|route| route.to.prefix() == 0 && !route.refuses);
    if defaults().next().is_none() {
        lines.push(Line::styled("  ▲ Aucune passerelle", WARNING));
    }
    for route in defaults() {
        let way = route.gateway.map_or_else(|| "directe".into(), |gateway| gateway.to_string());
        let card = route.card.map(|card| format!("  par {}", name(card))).unwrap_or_default();
        lines.push(row("Passerelle", way, card));
    }
    let (servers, more) = match &snapshot.behind {
        Some(behind) => (behind, "  par systemd-resolved"),
        None => (&snapshot.servers, ""),
    };
    for (i, server) in servers.iter().enumerate() {
        lines.push(row(if i == 0 { "DNS" } else { "" }, server.clone(), more.into()));
    }

    for card in &snapshot.cards {
        let (style, state) = match card.link.state {
            State::Connected => (GOOD, "connectée"),
            State::NoSignal => (WARNING, "sans signal"),
            State::Disabled => (DIM, "désactivée"),
        };
        let mut facts = String::new();
        if card.link.loopback {
            facts.push_str("  cette machine");
        }
        if let Some(megabits) = card.speed.filter(|_| card.link.state == State::Connected) {
            facts = format!("{facts}  {}", speed(megabits));
        }
        if let Some(hardware) = &card.hardware {
            facts = format!("{facts}  {hardware}");
        }
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Span::styled("● ", style),
            Span::styled(card.link.name.clone(), STRONG),
            Span::styled(format!("  {state}"), style),
            Span::styled(facts, DIM),
        ]));
        for address in addresses.get(&card.link.index).into_iter().flatten() {
            let local = match address.address {
                std::net::IpAddr::V6(v6) => v6.is_unicast_link_local(),
                std::net::IpAddr::V4(v4) => v4.is_link_local(),
            };
            let (style, note) = match address.note {
                Note::Duplicate => (BAD, "  déjà prise par une autre machine"),
                Note::Temporary => (DIM, "  temporaire"),
                Note::Deprecated => (DIM, "  ancienne"),
                Note::Usual if local => (DIM, "  réseau local seulement"),
                Note::Usual => (DIM, ""),
            };
            lines.push(Line::from(vec![
                Span::raw(format!("  {}/{}", address.address, address.prefix)),
                Span::styled(note, style),
            ]));
        }
    }

    lines.push(Line::default());
    lines.push(Line::styled("Routes", STRONG));
    for route in &snapshot.routes {
        let to = match (route.to.prefix(), route.to.address().is_ipv4()) {
            (0, true) => "tout IPv4".into(),
            (0, false) => "tout IPv6".into(),
            _ => route.to.to_string(),
        };
        let mut way = match (route.refuses, route.several, route.gateway) {
            (true, _, _) => "refusé".into(),
            (_, true, _) => "plusieurs chemins".into(),
            (_, _, Some(gateway)) => format!("par {gateway}"),
            (_, _, None) => "direct".into(),
        };
        if let Some(card) = route.card {
            way = format!("{way}  {}", name(card));
        }
        if route.table != MAIN_TABLE {
            way = format!("{way}  table {}", route.table);
        }
        lines.push(Line::from(vec![Span::raw(format!("  {to:<26} ")), Span::styled(way, DIM)]));
    }
    if snapshot.routes.is_empty() {
        lines.push(Line::styled("  aucune", DIM));
    }
    lines
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::time::Instant;

    pub fn with(cards: u32) -> View {
        let mut view = View::default();
        let list = (1..=cards).map(|index| Card {
            link: Link {
                index,
                name: format!("carte{index}"),
                state: State::Connected,
                loopback: false,
                received: 0,
                sent: 0,
            },
            speed: Some(2500),
            hardware: Some("02:00:00:00:00:01".into()),
        });
        let address = |card| Address {
            card,
            address: "192.0.2.7".parse().unwrap(),
            prefix: 24,
            note: Note::Usual,
        };
        let route = |card| Route {
            to: "0.0.0.0/0".parse().unwrap(),
            gateway: Some("192.0.2.1".parse().unwrap()),
            card: Some(card),
            refuses: false,
            several: false,
            metric: 1,
            table: MAIN_TABLE,
        };
        let snapshot = Snapshot {
            cards: list.collect(),
            addresses: (1..=cards).map(address).collect(),
            routes: (1..=cards).map(route).collect(),
            servers: vec!["192.0.2.53".into()],
            behind: None,
            complete: cards < 2,
        };
        view.task.last = Some((Instant::now(), Ok(snapshot)));
        view
    }

    #[test]
    fn a_card_is_shown_with_its_address_and_the_gateway() {
        let view = with(1);
        let Some((_, Ok(snapshot))) = &view.task.last else { panic!() };
        let text: Vec<String> = lines(snapshot).iter().map(ToString::to_string).collect();
        for expected in [
            "  Passerelle  192.0.2.1  par carte1",
            "● carte1  connectée  2,5 Gbit/s  02:00:00:00:00:01",
            "  192.0.2.7/24",
        ] {
            assert!(text.iter().any(|line| line == expected), "{expected}\n{text:#?}");
        }
    }

    #[test]
    fn scrolling_stops_at_both_ends() {
        let mut view = with(1);
        view.last_first.set(5);
        view.scroll(false);
        assert_eq!(view.first, 0);
        (0..100).for_each(|_| view.scroll(true));
        view.scroll(false);
        assert_eq!(view.first, 4);
    }
}
