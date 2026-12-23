//! Page "Réseau": cards, addresses, gateways, routes and name servers.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::thread;
use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::theme::{BAD, DIM, GOOD, STRONG, WARNING, WIDE, panel, split, text_panel, title};
use crate::diagnosis::{TARGETS_V4, TARGETS_V6};
use crate::link::{self, Link, State};
use crate::probe::public_address;
use crate::route::{self, Address, MAIN_TABLE, Note, Route};
use crate::task::Task;
use crate::text::escape;

const PERIOD: Duration = Duration::from_secs(2);
const FRESH: Duration = Duration::from_secs(5);
/// It goes out to the Internet: rarely, and only while the page is shown.
const PUBLIC_PERIOD: Duration = Duration::from_secs(60);
const PUBLIC_FRESH: Duration = Duration::from_secs(70);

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

/// In IPv4, then in IPv6.
type Public = [Option<IpAddr>; 2];

fn read_public() -> Public {
    thread::scope(|scope| {
        // The first of each is Cloudflare, which answers this question.
        [TARGETS_V4[0], TARGETS_V6[0]]
            .map(|server| scope.spawn(move || public_address(server)))
            .map(|asked| asked.join().ok().flatten())
    })
}

#[derive(Default)]
pub struct View {
    task: Task<Result<Snapshot, String>>,
    public: Task<Public>,
    shows_public: bool,
    first: usize,
    /// The first line when the end of the list is shown, set by drawing.
    last_first: Cell<usize>,
}

impl View {
    /// `public` tells if the public address is wanted.
    pub fn work(&mut self, shown: bool, public: bool) -> bool {
        let changed = self.task.poll();
        if shown && self.task.is_older(PERIOD) {
            self.task.start(read);
        }
        self.shows_public = public;
        if shown && public && self.public.is_older(PUBLIC_PERIOD) {
            self.public.start(read_public);
        }
        self.public.poll() || changed
    }

    pub fn scroll(&mut self, down: bool) {
        // From what is really shown, as the window or the list can change.
        let first = self.first.min(self.last_first.get());
        self.first =
            if down { (first + 1).min(self.last_first.get()) } else { first.saturating_sub(1) };
    }

    pub fn draw(&self, target: &mut Frame, area: Rect) {
        let mut notes = Vec::new();
        let snapshot = match &self.task.last {
            None => {
                notes.push(Line::styled("Lecture…", DIM));
                None
            }
            Some((_, Err(error))) => {
                notes.push(Line::styled(format!("▲ Lecture impossible : {error}."), WARNING));
                None
            }
            Some((at, Ok(snapshot))) => {
                if at.elapsed() > FRESH {
                    let age = at.elapsed().as_secs();
                    notes.push(Line::styled(format!("▲ Lu il y a {age} s"), WARNING));
                }
                if !snapshot.complete {
                    notes.push(Line::styled("▲ Liste incomplète", WARNING));
                }
                Some(snapshot)
            }
        };
        let rest = if notes.is_empty() { area } else { text_panel(target, area, "Réseau", notes) };
        let Some(snapshot) = snapshot else { return };
        let names = names(snapshot);
        let mut access = access(snapshot, &names);
        // An old answer may be the one of another network.
        let last = self.public.last.as_ref().filter(|(at, _)| at.elapsed() < PUBLIC_FRESH);
        if self.shows_public {
            access.extend(public(last.map(|(_, public)| public), snapshot));
        }
        let cards = cards(snapshot);
        let routes = routes(snapshot, &names);
        let (left, right) = split(rest, 0, 0);
        let fits = |lines: &[Line], area: Rect| {
            lines.iter().all(|line| line.width() + 4 <= usize::from(area.width))
        };
        // Nothing is cut to make two columns.
        let right = right
            .filter(|_| area.width >= WIDE)
            .filter(|right| fits(&cards, *right) && fits(&access, left) && fits(&routes, left));
        let Some(right) = right else {
            let mut all = access;
            for (name, lines) in [("Cartes", cards), ("Routes", routes)] {
                all.push(Line::default());
                all.push(title(name));
                all.extend(lines);
            }
            self.last_first.set(self.draw_part(target, rest, "Vers Internet", all));
            return;
        };
        let rest = text_panel(target, left, "Vers Internet", access);
        let last = self.draw_part(target, rest, "Routes", routes);
        let last = last.max(self.draw_part(target, right, "Cartes", cards));
        self.last_first.set(last);
    }

    /// A panel that scrolls. Returns the first line when its end is shown.
    fn draw_part(
        &self,
        target: &mut Frame,
        area: Rect,
        name: &'static str,
        lines: Vec<Line<'static>>,
    ) -> usize {
        let wanted = u16::try_from(lines.len()).unwrap_or(u16::MAX).saturating_add(2);
        let area = Rect { height: wanted.min(area.height), ..area };
        let height = usize::from(area.height.saturating_sub(2));
        // The end of the list stays at the bottom.
        let last = lines.len().saturating_sub(height);
        let first = self.first.min(last);
        let after = lines.len().saturating_sub(first + height);
        let corner = if last > 0 {
            Line::styled(format!("↑ {first}  ↓ {after} lignes"), DIM)
        } else {
            Line::default()
        };
        let inside = panel(target, area, title(name), corner);
        let shown: Vec<Line> = lines.into_iter().skip(first).take(height).collect();
        target.render_widget(Paragraph::new(shown), inside);
        last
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
        Span::styled(format!("{name:<12}"), DIM),
        Span::raw(value),
        Span::styled(more, DIM),
    ])
}

type Names<'a> = HashMap<u32, &'a str>;

fn names(snapshot: &Snapshot) -> Names<'_> {
    snapshot.cards.iter().map(|card| (card.link.index, card.link.name.as_str())).collect()
}

fn name(names: &Names, index: u32) -> String {
    names.get(&index).map_or("?", |name| name).to_owned()
}

fn access(snapshot: &Snapshot, names: &Names) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let defaults =
        || snapshot.routes.iter().filter(|route| route.to.prefix() == 0 && !route.refuses);
    if defaults().next().is_none() {
        lines.push(Line::styled("▲ Aucune passerelle", WARNING));
    }
    for route in defaults() {
        let way = route.gateway.map_or_else(|| "directe".into(), |gateway| gateway.to_string());
        let card =
            route.card.map(|card| format!("  par {}", name(names, card))).unwrap_or_default();
        lines.push(row("Passerelle", way, card));
    }
    let (servers, more) = match &snapshot.behind {
        Some(behind) => (behind, "  par systemd-resolved"),
        None => (&snapshot.servers, ""),
    };
    for (i, server) in servers.iter().enumerate() {
        lines.push(row(if i == 0 { "DNS" } else { "" }, server.clone(), more.into()));
    }

    lines
}

fn public(public: Option<&Public>, snapshot: &Snapshot) -> Vec<Line<'static>> {
    const NAME: &str = "IP publique";
    let Some(public) = public else {
        return vec![row(NAME, "…".into(), String::new())];
    };
    let mut lines = Vec::new();
    for address in public.iter().flatten() {
        let mine = snapshot.addresses.iter().any(|known| known.address == *address);
        let whose = if mine { "  cette machine" } else { "  de la box ou d'un VPN" };
        let name = if lines.is_empty() { NAME } else { "" };
        lines.push(row(name, address.to_string(), whose.into()));
    }
    if lines.is_empty() {
        lines.push(row(NAME, "inconnue".into(), "  Cloudflare ne répond pas".into()));
    }
    lines
}

fn cards(snapshot: &Snapshot) -> Vec<Line<'static>> {
    let mut addresses: HashMap<u32, Vec<&Address>> = HashMap::new();
    for address in &snapshot.addresses {
        addresses.entry(address.card).or_default().push(address);
    }
    let mut lines = Vec::new();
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
        if !lines.is_empty() {
            lines.push(Line::default());
        }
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

    lines
}

fn routes(snapshot: &Snapshot, names: &Names) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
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
            way = format!("{way}  {}", name(names, card));
        }
        if route.table != MAIN_TABLE {
            way = format!("{way}  table {}", route.table);
        }
        lines.push(Line::from(vec![Span::raw(format!("{to:<26} ")), Span::styled(way, DIM)]));
    }
    if snapshot.routes.is_empty() {
        lines.push(Line::styled("aucune", DIM));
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
        let names = names(snapshot);
        let lines = access(snapshot, &names).into_iter().chain(cards(snapshot));
        let text: Vec<String> = lines.map(|line| line.to_string()).collect();
        for expected in [
            "Passerelle  192.0.2.1  par carte1",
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
