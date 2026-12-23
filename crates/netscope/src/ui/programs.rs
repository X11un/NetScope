//! Page "Programmes": who uses the network, and with which addresses.

use netscope_proto::{Programs, Protocol, Request, Rule};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{
    ACCENT, Clicks, DIM, STRONG, Target, WARNING, amount, list, marker, panel, room, row,
    sparkline, split, title,
};
use crate::gap::Gap;
use crate::programs::{Activity, Exchange, Identity, Owner, Program};
use crate::service::Failure;
use crate::text::{Unit, escape, shorten, size};

#[derive(Default)]
pub struct View {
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
        let position = self.position();
        self.pick(if down { position + 1 } else { position.saturating_sub(1) });
    }

    pub fn pick(&mut self, wanted: usize) {
        if let Some(program) = self.activity.programs.get(wanted) {
            self.selected = Some(program.identity.clone());
        }
    }

    /// Asks to block the selected program, or says why it cannot be.
    pub fn block(&self) -> Result<Request, &'static str> {
        let program = self.activity.programs.get(self.position());
        let program = program.ok_or("aucun programme à bloquer")?;
        let path = program.path.clone();
        let path = path.ok_or("le fichier de ce programme est inconnu : blocage impossible")?;
        Ok(Request::Add { rule: Rule::Program { path } })
    }

    /// Lines about what the list lacks.
    fn doubts(&self, width: usize, unit: Unit) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        if let Some([received, sent]) = self.gap.unexplained() {
            let rates = amount(Some(received), Some(sent), unit, width);
            let room = room(width, &rates);
            let text = Span::styled(shorten("▲ Sans programme connu", room), WARNING);
            lines.push(row(vec![text], rates, width, false));
        }
        if !self.activity.complete && self.activity.is_read() {
            let text = "▲ Liste incomplète : trop d'échanges à suivre";
            lines.push(Line::styled(text, WARNING));
        }
        lines
    }

    /// What to show instead of the list.
    fn message(&self) -> Option<Line<'static>> {
        match &self.last {
            None => Some(Line::styled("Lecture…", DIM)),
            Some(Err(failure)) => Some(Line::styled(format!("▲ {failure}."), WARNING)),
            Some(Ok(())) if self.activity.programs.is_empty() => {
                let text = "Aucun programme n'a utilisé le réseau depuis une minute.";
                Some(Line::styled(text, DIM))
            }
            Some(Ok(())) => None,
        }
    }

    /// The list, without details nor selection, for another page.
    pub fn draw_busiest(&self, target: &mut Frame, area: Rect, unit: Unit, clicks: &mut Clicks) {
        self.draw_list(target, area, "Programmes", unit, None, clicks);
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
        let corner = if programs.is_empty() {
            Line::default()
        } else {
            Line::styled(format!("{} depuis une minute", programs.len()), DIM)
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
        let line = |i: usize| program_line(&programs[i], Some(i) == selected, width, unit);
        let what = (programs.len(), selected.unwrap_or(0), "programme");
        let click = |i| if selected.is_some() { Target::Row(i) } else { Target::Program(i) };
        list(target, rows, what, line, click, clicks);
        target.render_widget(Paragraph::new(below), notes);
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, unit: Unit, clicks: &mut Clicks) {
        let programs = &self.activity.programs;
        let selected = self.position();
        let Some(program) = programs.get(selected) else {
            let height = area.height.min(6);
            self.draw_list(target, Rect { height, ..area }, "Programmes", unit, None, clicks);
            return;
        };
        let doubts = self.doubts(area.width.into(), unit).len();
        let wanted = count_lines(programs.len() + doubts) + 2;
        let (top, side) = split(area, wanted, 9);
        self.draw_list(target, top, "Programmes", unit, Some(selected), clicks);
        if let Some(side) = side {
            draw_details(target, side, program, unit);
        }
    }
}

fn count_lines(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX - 8).min(u16::MAX - 8)
}

fn program_line(program: &Program, selected: bool, width: usize, unit: Unit) -> Line<'static> {
    const SPARK: usize = 12;
    let owner = match program.identity.owner {
        Owner::User => "",
        Owner::System => "  système",
        Owner::Kernel => "  noyau",
    };
    let volume = &program.volume;
    let mut right =
        amount(volume.received_bytes_per_second, volume.sent_bytes_per_second, unit, width);
    if room(width, &right) >= 24 + SPARK {
        right.insert(0, sparkline(|age| program.recent.get(age).copied(), SPARK));
    }
    let room = room(width, &right);
    let label = shorten(&program.identity.label(), room.saturating_sub(2 + owner.chars().count()));
    let left = vec![
        marker(selected),
        Span::styled(label, if selected { STRONG } else { Style::new() }),
        Span::styled(owner, DIM),
    ];
    row(left, right, width, selected)
}

fn draw_details(target: &mut Frame, area: Rect, program: &Program, unit: Unit) {
    let name = shorten(&program.identity.label(), usize::from(area.width) / 2);
    let corner = match program.processes.as_slice() {
        [only] => format!("processus {only}"),
        several => format!("{} processus", several.len()),
    };
    let inside = panel(target, area, Line::styled(name, ACCENT), Line::styled(corner, DIM));
    let width = usize::from(inside.width);
    let fact = |name: &str, text: String| {
        Line::from(vec![Span::styled(format!("{name:<9}"), DIM), Span::raw(text)])
    };
    // What the key b would block: a script shows its interpreter here.
    let file = program
        .path
        .as_ref()
        .map_or_else(|| "inconnu : ne peut pas être bloqué".into(), |path| escape(path.as_bytes()));
    let volume = &program.volume;
    let [received, sent] =
        [volume.received_bytes, volume.sent_bytes].map(|bytes| size(bytes as f64));
    let total = format!("↓ {received}  ↑ {sent}  avec ces adresses");
    let facts = vec![
        fact("Fichier", shorten(&file, width.saturating_sub(9))),
        fact("Échangé", shorten(&total, width.saturating_sub(9))),
        Line::default(),
    ];
    let [top, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(inside);
    target.render_widget(Paragraph::new(facts), top);
    let line = |i: usize| peer_line(&program.peers[i], width, unit);
    let what = (program.peers.len(), 0, "adresse");
    // The addresses cannot be selected.
    list(target, rest, what, line, Target::Row, &mut Clicks::new());
}

fn peer_line(exchange: &Exchange, width: usize, unit: Unit) -> Line<'static> {
    let peer = &exchange.peer;
    let protocol = match peer.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Mptcp => "mptcp",
        Protocol::Ping => "ping",
        Protocol::Raw => "paquets bruts",
        Protocol::Frame => "trames directes",
        Protocol::Other => "autre protocole",
    };
    // "vers" would be wrong: here the other machine came to us.
    let port = if peer.port == 0 {
        format!(" {protocol}")
    } else if peer.served {
        format!(" ici {protocol} {}", peer.port)
    } else {
        format!(" {protocol} {}", peer.port)
    };
    let address = match peer.protocol {
        Protocol::Frame => "adresse inconnue".into(),
        _ => peer.address.to_string(),
    };
    let volume = &exchange.volume;
    let rates = amount(volume.received_bytes_per_second, volume.sent_bytes_per_second, unit, width);
    let room = room(width, &rates).saturating_sub(port.len());
    let left = vec![Span::raw(shorten(&address, room)), Span::styled(port, DIM)];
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
