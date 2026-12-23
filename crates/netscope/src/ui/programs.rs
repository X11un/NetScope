//! Page "Programmes": who uses the network, and with which addresses.

use netscope_proto::{Programs, Protocol, Request, Rule};
use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{DIM, FRAME_WIDTH, STRONG, WARNING, amount, frame, window};
use crate::gap::Gap;
use crate::programs::{Activity, Exchange, Identity, Owner, Program, Volume};
use crate::service::Failure;
use crate::text::{Unit, escape, shorten};

/// Under this height only the programs are shown, without their addresses.
const BOTH_FRAMES: u16 = 10;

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
        let wanted = if down { position + 1 } else { position.saturating_sub(1) };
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
            let volume = Volume {
                received_bytes_per_second: Some(received),
                sent_bytes_per_second: Some(sent),
                ..Volume::default()
            };
            let text = shorten("▲ Sans programme connu", room(width, unit));
            lines.push(row(vec![Span::styled(text, WARNING)], &volume, width, unit));
        }
        if !self.activity.complete && self.activity.is_read() {
            let text = "▲ Liste incomplète : trop d'échanges à suivre";
            lines.push(Line::styled(text, WARNING));
        }
        lines
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, unit: Unit) {
        let area =
            Rect { x: area.x + 1, width: area.width.saturating_sub(2).min(FRAME_WIDTH), ..area }
                .intersection(area);
        let programs = &self.activity.programs;
        let message = match &self.last {
            None => Some(("Lecture…".into(), DIM)),
            Some(Err(failure)) => Some((format!("▲ {failure}."), WARNING)),
            Some(Ok(())) if programs.is_empty() => {
                Some(("Aucun programme n'a utilisé le réseau depuis une minute.".into(), DIM))
            }
            Some(Ok(())) => None,
        };
        if let Some((text, style)) = message {
            let place = Rect { height: 4, ..area }.intersection(area);
            let mut text = vec![Line::styled(text, style)];
            text.extend(self.doubts(place.width.saturating_sub(4).into(), unit));
            target.render_widget(frame(vec![Span::styled("Programmes", STRONG)]), place);
            target.render_widget(
                Paragraph::new(text).wrap(Wrap { trim: true }),
                place.inner(Margin::new(2, 1)),
            );
            return;
        }

        let selected = self.position();
        let width = usize::from(area.width.saturating_sub(4));
        let warning = lines(self.doubts(width, unit).len());
        let wanted = lines(programs.len()) + 2 + warning;
        let height =
            if area.height < BOTH_FRAMES { area.height } else { wanted.min(area.height / 2) };
        let top = Rect { height, ..area }.intersection(area);
        self.draw_programs(target, top, selected, unit);
        if area.height >= BOTH_FRAMES
            && let Some(program) = programs.get(selected)
        {
            let left = area.height - height;
            let bottom = Rect {
                y: area.y + height,
                height: left.min(lines(program.peers.len()) + 3),
                ..area
            };
            draw_peers(target, bottom, program, unit);
        }
    }

    fn draw_programs(&self, target: &mut Frame, area: Rect, selected: usize, unit: Unit) {
        let programs = &self.activity.programs;
        let inside = area.inner(Margin::new(2, 1));
        let doubts = self.doubts(inside.width.into(), unit);
        let height = usize::from(inside.height).saturating_sub(doubts.len());
        let (shown, hidden) = window(programs.len(), selected, height);
        let width = usize::from(inside.width);
        let mut lines: Vec<Line> =
            shown.map(|i| program_line(&programs[i], i == selected, width, unit)).collect();
        lines.extend(others(hidden, "programme"));
        lines.extend(doubts);
        target.render_widget(frame(vec![Span::styled("Programmes", STRONG)]), area);
        target.render_widget(Paragraph::new(lines), inside);
    }
}

fn lines(count: usize) -> u16 {
    u16::try_from(count).unwrap_or(u16::MAX - 8).min(u16::MAX - 8)
}

fn others(hidden: usize, what: &str) -> Option<Line<'static>> {
    let plural = if hidden > 1 { "s" } else { "" };
    (hidden > 0).then(|| Line::styled(format!("  … {hidden} autre{plural} {what}{plural}"), DIM))
}

/// `text` on the left, both rates on the right.
fn row(text: Vec<Span<'static>>, volume: &Volume, width: usize, unit: Unit) -> Line<'static> {
    let used: usize = text.iter().map(Span::width).sum();
    let rates = 2 * (unit.rate_width() + 4);
    let mut spans = text;
    spans.push(Span::raw(" ".repeat(width.saturating_sub(used + rates))));
    spans.extend(amount(volume.received_bytes_per_second, volume.sent_bytes_per_second, unit));
    Line::from(spans)
}

/// Columns left for the text of a row.
fn room(width: usize, unit: Unit) -> usize {
    width.saturating_sub(2 * (unit.rate_width() + 4))
}

fn program_line(program: &Program, selected: bool, width: usize, unit: Unit) -> Line<'static> {
    let owner = match program.identity.owner {
        Owner::User => "",
        Owner::System => "  système",
        Owner::Kernel => "  noyau",
    };
    let label = shorten(
        &program.identity.label(),
        room(width, unit).saturating_sub(2 + owner.chars().count()),
    );
    let text = vec![
        Span::styled(if selected { "▸ " } else { "  " }, STRONG),
        Span::styled(label, if selected { STRONG } else { Style::new() }),
        Span::styled(owner, DIM),
    ];
    row(text, &program.volume, width, unit)
}

fn draw_peers(target: &mut Frame, area: Rect, program: &Program, unit: Unit) {
    let inside = area.inner(Margin::new(2, 1));
    let width = usize::from(inside.width);
    let (shown, hidden) =
        window(program.peers.len(), 0, usize::from(inside.height).saturating_sub(1));
    // What the key b would block: a script shows its interpreter here.
    let file = match &program.path {
        Some(path) => format!("  fichier {}", escape(path.as_bytes())),
        None => "  fichier inconnu : ne peut pas être bloqué".into(),
    };
    let mut lines = vec![Line::styled(shorten(&file, width), DIM)];
    lines.extend(shown.map(|i| peer_line(&program.peers[i], width, unit)));
    lines.extend(others(hidden, "adresse"));
    let count = program.processes.len();
    let processes = if count == 1 {
        format!("  processus {}", program.processes[0])
    } else {
        format!("  {count} processus")
    };
    let title = vec![
        Span::styled(shorten(&program.identity.label(), width / 2), STRONG),
        Span::styled(processes, DIM),
    ];
    target.render_widget(frame(title), area);
    target.render_widget(Paragraph::new(lines), inside);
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
    let address = shorten(&address, room(width, unit).saturating_sub(port.len() + 2));
    let text = vec![Span::raw(format!("  {address}")), Span::styled(port, DIM)];
    row(text, &exchange.volume, width, unit)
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
