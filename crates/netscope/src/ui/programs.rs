//! Page tr("Programmes", "Programs"): who uses the network, now or in the last days, and with
//! which addresses.

use netscope_proto::{History, Programs, Protocol, Request, Rule};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::history::{self, Period};
use super::ports;
use super::theme::{
    ACCENT, ACTIVE, Clicks, DIM, STRONG, Target, WARNING, amount, list, marker, panel, room, row,
    sparkline, split, title,
};
use crate::gap::Gap;
use crate::lang::{Words, tr, words};
use crate::names::Names;
use crate::programs::{Activity, Exchange, Identity, Program};
use crate::service::Failure;
use crate::text::{Unit, escape, shorten, size};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Present,
    Past(Period),
    Ports,
}

const TABS: [(Tab, Words); 5] = [
    (Tab::Present, ("Maintenant", "Now")),
    (Tab::Ports, ("Ports ouverts", "Open ports")),
    // Only with the history.
    (Tab::Past(Period::Day), ("24 heures", "24 hours")),
    (Tab::Past(Period::Week), ("7 jours", "7 days")),
    (Tab::Past(Period::Month), ("30 jours", "30 days")),
];
const WITHOUT_HISTORY: usize = 2;

#[derive(Default)]
pub struct View {
    /// Position in `TABS`.
    tab: usize,
    has_history: bool,
    ports: ports::View,
    history: history::View,
    activity: Activity,
    /// None until the first answer.
    last: Option<Result<(), Failure>>,
    gap: Gap,
    /// `link::total()` at the last comparison.
    cards: Option<[u64; 2]>,
    /// The busiest one until the user chooses.
    selected: Option<Identity>,
}

impl View {
    /// `cards` is `link::total()` at the same moment.
    pub fn receive(&mut self, result: Result<Programs, Failure>, cards: Option<[u64; 2]>) {
        self.last = Some(match result {
            Ok(report) => {
                self.activity.update(report);
                self.compare(cards);
                Ok(())
            }
            Err(failure) => {
                self.activity = Activity::default();
                self.gap = Gap::default();
                self.cards = None;
                Err(failure)
            }
        });
    }

    pub fn receive_history(&mut self, result: Result<History, Failure>) {
        self.history.receive(result);
    }

    /// How many programs were first seen in the last 24 hours.
    pub fn new_count(&self) -> usize {
        self.history.new_programs().len()
    }

    /// From the options.
    pub fn set_history(&mut self, on: bool) {
        self.has_history = on;
        self.show_tab(self.tab);
    }

    /// Returns whether something changed.
    pub fn work(&mut self, shown: bool) -> bool {
        self.ports.work(shown && self.tab() == Tab::Ports)
    }

    fn tabs(&self) -> &'static [(Tab, Words)] {
        if self.has_history { &TABS } else { &TABS[..WITHOUT_HISTORY] }
    }

    fn tab(&self) -> Tab {
        TABS[self.tab].0
    }

    fn period(&self) -> Option<Period> {
        match self.tab() {
            Tab::Past(period) => Some(period),
            _ => None,
        }
    }

    pub fn next_tab(&mut self) {
        self.tab = (self.tab + 1) % self.tabs().len();
    }

    pub fn show_tab(&mut self, wanted: usize) {
        self.tab = if wanted < self.tabs().len() { wanted } else { 0 };
    }

    pub fn show_present(&mut self) {
        self.tab = 0;
    }

    pub fn shows_history(&self) -> bool {
        self.period().is_some()
    }

    fn compare(&mut self, cards: Option<[u64; 2]>) {
        let Some((seconds, programs)) = self.activity.moved() else {
            // The first reading. A reading seen twice changes nothing.
            self.cards = self.cards.or(cards);
            return;
        };
        if let (Some(now), Some(before)) = (cards, self.cards) {
            // A card that went away takes its total with it: skip this time.
            let moved = [0, 1].map(|i| now[i].checked_sub(before[i]));
            if let [Some(received), Some(sent)] = moved {
                self.gap.add(seconds, [received as f64, sent as f64], programs);
            }
        }
        self.cards = cards;
    }

    fn position(&self) -> usize {
        let programs = &self.activity.programs;
        programs
            .iter()
            .position(|program| Some(&program.identity) == self.selected.as_ref())
            .unwrap_or(0)
    }

    pub fn select(&mut self, down: bool) {
        if self.tab() == Tab::Ports {
            return self.ports.select(down);
        }
        if let Some(period) = self.period() {
            return self.history.select(period, down);
        }
        let position = self.position();
        self.pick(if down { position + 1 } else { position.saturating_sub(1) });
    }

    pub fn pick(&mut self, wanted: usize) {
        if self.tab() == Tab::Ports {
            return self.ports.pick(wanted);
        }
        if let Some(period) = self.period() {
            return self.history.pick(period, wanted);
        }
        if let Some(program) = self.activity.programs.get(wanted) {
            self.selected = Some(program.identity.clone());
        }
    }

    /// Asks to block the selected program, or says why it cannot be.
    /// `card` is the one to close a port on.
    pub fn block(&self, card: Option<&str>) -> Result<Request, &'static str> {
        if self.tab() == Tab::Ports {
            return self.ports.block(card);
        }
        if let Some(period) = self.period() {
            return self.history.block(period);
        }
        let program = self.activity.programs.get(self.position());
        let program = program.ok_or(tr("aucun programme à bloquer", "no program to block"))?;
        let path = program.path.clone();
        let path = path.ok_or(tr(
            "le fichier de ce programme est inconnu : blocage impossible",
            "the file of this program is unknown: it cannot be blocked",
        ))?;
        Ok(Request::Add { rule: Rule::Program { path } })
    }

    /// Lines about what the list lacks.
    fn doubts(&self, width: usize, unit: Unit) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        if let Some([received, sent]) = self.gap.unexplained() {
            let rates = amount(Some(received), Some(sent), unit, width);
            let room = room(width, &rates);
            let text = Span::styled(
                shorten(tr("▲ Sans programme connu", "▲ Without a known program"), room),
                WARNING,
            );
            lines.push(row(vec![text], rates, width, false));
        }
        if !self.activity.complete && self.activity.is_read() {
            let text = tr(
                "▲ Liste incomplète : trop d'échanges à suivre",
                "▲ Incomplete list: too much traffic to follow",
            );
            lines.push(Line::styled(text, WARNING));
        }
        lines
    }

    /// What to show instead of the list.
    fn message(&self) -> Option<Line<'static>> {
        match &self.last {
            None => Some(Line::styled(tr("Lecture…", "Reading…"), DIM)),
            Some(Err(failure)) => Some(Line::styled(format!("▲ {failure}."), WARNING)),
            Some(Ok(())) if self.activity.programs.is_empty() => {
                let text = tr(
                    "Aucun programme n'a utilisé le réseau depuis une minute.",
                    "No program has used the network for a minute.",
                );
                Some(Line::styled(text, DIM))
            }
            Some(Ok(())) => None,
        }
    }

    /// The list, without details nor selection, for another page.
    pub fn draw_busiest(&self, target: &mut Frame, area: Rect, unit: Unit, clicks: &mut Clicks) {
        self.draw_list(target, area, tr("Programmes", "Programs"), unit, None, clicks);
    }

    fn draw_list(
        &self,
        target: &mut Frame,
        area: Rect,
        name: &'static str,
        unit: Unit,
        selected: Option<usize>,
        clicks: &mut Clicks,
    ) {
        let programs = &self.activity.programs;
        let corner = match self.new_count() {
            0 => Line::default(),
            1 => Line::styled(tr("▲ 1 nouveau en 24 h", "▲ 1 new in 24 h"), WARNING),
            count => {
                Line::styled(tr!("▲ {count} nouveaux en 24 h", "▲ {count} new in 24 h"), WARNING)
            }
        };
        let inside = panel(target, area, title(name), corner);
        let width = usize::from(inside.width);
        let mut below = self.doubts(width, unit);
        if let Some(message) = self.message() {
            below.insert(0, message);
            target.render_widget(Paragraph::new(below).wrap(Wrap { trim: true }), inside);
            return;
        }
        let [rows, notes] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(count_lines(below.len()))])
                .areas(inside);
        let line = |i: usize| {
            let new = self.history.new_programs().contains(&programs[i].identity);
            program_line(&programs[i], new, Some(i) == selected, width, unit)
        };
        let what = (programs.len(), selected.unwrap_or(0), tr("programme", "program"));
        let click = |i| if selected.is_some() { Target::Row(i) } else { Target::Program(i) };
        list(target, rows, what, line, click, clicks);
        target.render_widget(Paragraph::new(below), notes);
    }

    pub fn draw(
        &self,
        target: &mut Frame,
        area: Rect,
        unit: Unit,
        names: &Names,
        clicks: &mut Clicks,
    ) {
        let [periods, area] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
        self.draw_tabs(target, periods, clicks);
        if self.tab() == Tab::Ports {
            return self.ports.draw(target, area, clicks);
        }
        if let Some(period) = self.period() {
            return self.history.draw(target, area, period, clicks);
        }
        let programs = &self.activity.programs;
        let selected = self.position();
        let Some(program) = programs.get(selected) else {
            let height = area.height.min(6);
            self.draw_list(
                target,
                Rect { height, ..area },
                tr("Programmes", "Programs"),
                unit,
                None,
                clicks,
            );
            return;
        };
        let doubts = self.doubts(area.width.into(), unit).len();
        let wanted = count_lines(programs.len() + doubts) + 2;
        let (top, side) = split(area, wanted, 9);
        self.draw_list(target, top, tr("Programmes", "Programs"), unit, Some(selected), clicks);
        if let Some(side) = side {
            draw_details(target, side, program, unit, names);
        }
    }
}

impl View {
    fn draw_tabs(&self, target: &mut Frame, area: Rect, clicks: &mut Clicks) {
        let mut place = area;
        for (i, (_, name)) in self.tabs().iter().enumerate() {
            let style = if i == self.tab { ACTIVE } else { DIM };
            let text = Span::styled(format!(" {} ", words(*name)), style);
            place.width = u16::try_from(text.width()).unwrap_or(u16::MAX);
            let shown = place.intersection(area);
            target.render_widget(text, shown);
            clicks.push((shown, Target::Period(i)));
            place.x = place.x.saturating_add(place.width);
        }
    }
}

fn count_lines(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX - 8).min(u16::MAX - 8)
}

fn program_line(
    program: &Program,
    new: bool,
    selected: bool,
    width: usize,
    unit: Unit,
) -> Line<'static> {
    const SPARK: usize = 12;
    let owner = program.identity.owner_text();
    let tag = if new { tr("  nouveau", "  new") } else { "" };
    let volume = &program.volume;
    let mut right =
        amount(volume.received_bytes_per_second, volume.sent_bytes_per_second, unit, width);
    if room(width, &right) >= 24 + SPARK {
        right.insert(0, sparkline(|age| program.recent.get(age).copied(), SPARK));
    }
    let room = room(width, &right);
    let label = shorten(
        &program.identity.label(),
        room.saturating_sub(2 + owner.chars().count() + tag.len()),
    );
    let left = vec![
        marker(selected),
        Span::styled(label, if selected { STRONG } else { Style::new() }),
        Span::styled(owner, DIM),
        Span::styled(tag, WARNING),
    ];
    row(left, right, width, selected)
}

fn draw_details(target: &mut Frame, area: Rect, program: &Program, unit: Unit, names: &Names) {
    let name = shorten(&program.identity.label(), usize::from(area.width) / 2);
    let corner = match program.processes.as_slice() {
        [only] => tr!("processus {only}", "process {only}"),
        several => tr!("{} processus", "{} processes", several.len()),
    };
    let inside = panel(target, area, Line::styled(name, ACCENT), Line::styled(corner, DIM));
    let width = usize::from(inside.width);
    let fact = |name: &str, text: String| {
        Line::from(vec![Span::styled(format!("{name:<9}"), DIM), Span::raw(text)])
    };
    // What the key b would block: a script shows its interpreter here.
    let file = program.path.as_ref().map_or_else(
        || tr("inconnu : ne peut pas être bloqué", "unknown: cannot be blocked").into(),
        |path| escape(path.as_bytes()),
    );
    let volume = &program.volume;
    let [received, sent] =
        [volume.received_bytes, volume.sent_bytes].map(|bytes| size(bytes as f64));
    let total = format!("↓ {received}  ↑ {sent}");
    let facts = vec![
        fact(tr("Fichier", "File"), shorten(&file, width.saturating_sub(9))),
        fact(tr("Échangé", "Traffic"), shorten(&total, width.saturating_sub(9))),
        Line::default(),
    ];
    let [top, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(inside);
    target.render_widget(Paragraph::new(facts), top);
    let line = |i: usize| peer_line(&program.peers[i], width, unit, names);
    let what = (program.peers.len(), 0, tr("adresse", "address"));
    // The addresses cannot be selected.
    list(target, rest, what, line, Target::Row, &mut Clicks::new());
}

fn peer_line(exchange: &Exchange, width: usize, unit: Unit, names: &Names) -> Line<'static> {
    let peer = &exchange.peer;
    let protocol = match peer.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Mptcp => "mptcp",
        Protocol::Ping => "ping",
        Protocol::Raw => tr("paquets bruts", "raw packets"),
        Protocol::Frame => tr("trames directes", "direct frames"),
        Protocol::Other => tr("autre protocole", "other protocol"),
    };
    // "vers" would be wrong: here the other machine came to us.
    let port = if peer.port == 0 {
        format!(" {protocol}")
    } else if peer.served {
        tr!(" ici {protocol} {}", " here {protocol} {}", peer.port)
    } else {
        format!(" {protocol} {}", peer.port)
    };
    let address = match peer.protocol {
        Protocol::Frame => tr("adresse inconnue", "unknown address").into(),
        _ => peer.address.to_string(),
    };
    let volume = &exchange.volume;
    let rates = amount(volume.received_bytes_per_second, volume.sent_bytes_per_second, unit, width);
    let room = room(width, &rates).saturating_sub(port.len());
    let mut left = match names.label(peer.address) {
        // The name first: it is what one looks for.
        Some(name) => {
            let left = room.saturating_sub(name.chars().count() + 2);
            let address = if address.len() <= left { format!("  {address}") } else { "".into() };
            vec![Span::raw(shorten(&name, room)), Span::styled(address, DIM)]
        }
        None => vec![Span::raw(shorten(&address, room))],
    };
    left.push(Span::styled(port, DIM));
    row(left, rates, width, false)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::programs::tests::{flow, report};

    pub fn with(count: u32) -> View {
        let mut view = View::default();
        let flows = |bytes: u64| {
            let flows = (0..count).flat_map(move |i| {
                (0..12).map(move |j| {
                    let name = format!("prog{i:02}");
                    flow(i, &name, &format!("2001:db8::{j}"), bytes * u64::from(count - i))
                })
            });
            flows.collect()
        };
        view.receive(Ok(report(1, 1000, flows(0))), None);
        view.receive(Ok(report(1, 2000, flows(5000))), None);
        view.history = history::tests::with(count);
        view.has_history = true;
        view.ports = ports::tests::with(count);
        view
    }

    #[test]
    fn traffic_of_no_program_is_told_even_with_an_empty_list() {
        for flows in [0, 1] {
            let mut view = View::default();
            for second in 1..60u64 {
                let list = (0..flows).map(|i| flow(i, "known", "10.0.0.2", second)).collect();
                view.receive(Ok(report(1, second * 1000, list)), Some([0, second * 5_000_000]));
            }
            let text: Vec<String> =
                view.doubts(71, Unit::Bytes).iter().map(ToString::to_string).collect();
            assert!(text[0].contains("Sans programme connu") && text[0].contains("Mo/s"));
            // A new service counts from zero: the comparison starts again.
            view.receive(Err(Failure::Absent), None);
            assert!(view.gap.unexplained().is_none());
        }
    }

    #[test]
    fn a_name_comes_before_its_address_if_there_is_room() {
        let mut view = with(1);
        let mut peer = view.activity.programs[0].peers.remove(0);
        peer.peer.address = "10.0.0.2".parse().unwrap();
        let names = crate::names::tests::with("10.0.0.2", &["www.example.org"]);
        let line = |width| peer_line(&peer, width, Unit::Bytes, &names).to_string();
        assert!(line(80).starts_with("www.example.org  10.0.0.2 tcp"), "{}", line(80));
        assert!(line(54).starts_with("www.example.org tcp"), "{}", line(54));
        assert!(line(40).starts_with("www"), "{}", line(40));
    }

    #[test]
    fn the_choice_follows_the_program() {
        let mut view = with(3);
        view.select(true);
        assert_eq!(view.activity.programs[view.position()].identity.name, "prog01");
        view.receive(Ok(report(1, 3000, vec![flow(1, "prog01", "10.0.0.2", 9)])), None);
        assert_eq!(view.position(), 0);
        view.select(false);
        assert_eq!(view.activity.programs[view.position()].identity.name, "prog01");
    }
}
