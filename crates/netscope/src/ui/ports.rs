//! The ports open on this machine, in the page "Programmes".

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use netscope_proto::{Direction, Kind, Request, Rule};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{
    Clicks, DIM, STRONG, Target, WARNING, list, marker, panel, room, row, split, text_panel, title,
};
use crate::ports::{Port, Reach, Report, read};
use crate::programs::Identity;
use crate::task::Task;
use crate::text::shorten;

const PERIOD: Duration = Duration::from_secs(2);

/// What stays the same from one reading to the next.
type Key = (Reach, bool, u16, Option<Identity>);

fn key(port: &Port) -> Key {
    (port.reach, port.udp, port.port, port.program.clone())
}

#[derive(Default)]
pub struct View {
    task: Task<io::Result<Report>>,
    selected: Option<Key>,
}

fn protocol(port: &Port) -> &'static str {
    if port.udp { "udp" } else { "tcp" }
}

fn describe(reach: Reach) -> String {
    match reach {
        Reach::Everywhere => "toutes les cartes".into(),
        Reach::Machine => "cette machine".into(),
        Reach::Address(address) => address.to_string(),
    }
}

impl View {
    /// Returns whether something changed.
    pub fn work(&mut self, shown: bool) -> bool {
        if shown && self.task.is_older(PERIOD) {
            self.task.start(read);
        }
        self.task.poll()
    }

    fn ports(&self) -> &[Port] {
        match &self.task.last {
            Some((_, Ok(report))) => &report.ports,
            _ => &[],
        }
    }

    fn position(&self) -> usize {
        let selected = |port: &Port| self.selected.as_ref() == Some(&key(port));
        self.ports().iter().position(selected).unwrap_or(0)
    }

    pub fn select(&mut self, down: bool) {
        let position = self.position();
        self.pick(if down { position + 1 } else { position.saturating_sub(1) });
    }

    pub fn pick(&mut self, wanted: usize) {
        let chosen = self.ports().get(wanted).map(key);
        self.selected = chosen.or(self.selected.take());
    }

    /// Asks to close the selected port to what arrives on this card.
    pub fn block(&self, card: Option<&str>) -> Result<Request, &'static str> {
        let port = self.ports().get(self.position()).ok_or("aucun port à bloquer")?;
        if port.reach == Reach::Machine {
            return Err("ce port est déjà fermé aux autres machines");
        }
        Ok(Request::Add {
            rule: Rule::Traffic {
                direction: Direction::In,
                card: card.ok_or("aucune carte réseau")?.to_owned(),
                network: None,
                protocol: Some(if port.udp { Kind::Udp } else { Kind::Tcp }),
                port: Some(port.port),
            },
        })
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, card: Option<&str>, clicks: &mut Clicks) {
        let report = match &self.task.last {
            Some((_, Ok(report))) => report,
            other => {
                let line = match other {
                    Some((_, Err(error))) => {
                        Line::styled(format!("▲ Lecture impossible : {error}."), WARNING)
                    }
                    _ => Line::styled("Lecture…", DIM),
                };
                text_panel(target, area, "Ports ouverts", vec![line]);
                return;
            }
        };
        let ports = &report.ports;
        let mut notes = Vec::new();
        if let Some(failure) = &report.failure {
            notes.push(Line::styled(format!("▲ Programmes inconnus : {failure}."), WARNING));
        }
        if !report.all_named {
            let text = "▲ Trop de programmes : certains sont affichés comme inconnus";
            notes.push(Line::styled(text, WARNING));
        }
        if !report.complete {
            notes.push(Line::styled("▲ Liste incomplète : trop de ports", WARNING));
        }
        if ports.is_empty() {
            notes.push(Line::styled("Aucun programme n'attend de connexion.", DIM));
        }
        let selected = self.position();
        let below = super::theme::wrapped_height(&notes, area.width) - 2;
        let wanted = u16::try_from(ports.len()).unwrap_or(u16::MAX / 2).saturating_add(2 + below);
        let (top, side) = if ports.is_empty() { (area, None) } else { split(area, wanted, 11) };
        let outside = ports.iter().filter(|port| port.reach != Reach::Machine).count();
        let corner = Line::styled(format!("{outside} vers l'extérieur sur {}", ports.len()), DIM);
        let inside = panel(target, top, title("Ports ouverts"), corner);
        let height = super::theme::wrapped_height(&notes, top.width) - 2;
        let [rows, below] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(height)]).areas(inside);
        let line = |i: usize| port_line(&ports[i], i == selected, rows.width.into());
        list(target, rows, (ports.len(), selected, "port"), line, Target::Row, clicks);
        target.render_widget(Paragraph::new(notes).wrap(Wrap { trim: true }), below);
        if let (Some(side), Some(port)) = (side, ports.get(selected)) {
            draw_details(target, side, port, card);
        }
    }
}

fn port_line(port: &Port, selected: bool, width: usize) -> Line<'static> {
    let label = port.program.as_ref().map_or_else(|| "programme inconnu".into(), Identity::label);
    let owner = port.program.as_ref().map_or("", Identity::owner_text);
    let owner = if port.temporary { "  temporaire" } else { owner };
    let outside = port.reach != Reach::Machine;
    let reach = format!("  {}", shorten(&describe(port.reach), width / 3));
    let right = vec![if outside { Span::raw(reach) } else { Span::styled(reach, DIM) }];
    let left = vec![
        marker(selected),
        Span::styled(format!("{:>5} ", port.port), if outside { STRONG } else { DIM }),
        Span::styled(format!("{}  ", protocol(port)), DIM),
    ];
    let room = room(width, &right).saturating_sub(13);
    let name = shorten(&label, room.saturating_sub(owner.chars().count()));
    row([left, vec![Span::raw(name), Span::styled(owner, DIM)]].concat(), right, width, selected)
}

fn draw_details(target: &mut Frame, area: Rect, port: &Port, card: Option<&str>) {
    let name = Line::from(vec![Span::styled(
        format!("Port {} {}", port.port, protocol(port)),
        super::theme::ACCENT,
    )]);
    let inside = panel(target, area, name, Line::default());
    let width = usize::from(inside.width);
    let fact = |name: &str, text: String| {
        Line::from(vec![
            Span::styled(format!("{name:<11}"), DIM),
            Span::raw(shorten(&text, width.saturating_sub(11))),
        ])
    };
    let name = port.program.as_ref().and_then(|program| program.executable.clone());
    let file = match (&port.path, name) {
        (Some(path), _) => path.clone(),
        (None, Some(name)) => format!("{name} (son dossier n'est connu que de root)"),
        (None, None) => "inconnu".into(),
    };
    let addresses: Vec<String> = port.addresses.iter().map(IpAddr::to_string).collect();
    let processes: Vec<String> = port.processes.iter().map(u32::to_string).collect();
    let mut lines = vec![
        fact("Ouvert à", describe(port.reach)),
        fact("Adresse", addresses.join(", ")),
        fact("Fichier", file),
        fact("Processus", processes.join(", ")),
        Line::default(),
    ];
    lines.push(Line::styled(
        match port.reach {
            Reach::Machine => "Seuls les programmes de cette machine peuvent le joindre.",
            Reach::Address(address) if address.is_multicast() => {
                "Reçoit ce qui est envoyé à un groupe de machines du réseau local."
            }
            _ => {
                "D'autres machines peuvent le joindre, sauf si un pare-feu comme firewalld \
                 l'empêche : NetScope ne lit pas ses règles."
            }
        },
        DIM,
    ));
    if port.temporary {
        let text = "Numéro choisi par le système : souvent un programme qui attend une réponse.";
        lines.push(Line::styled(text, DIM));
    }
    if let (true, Some(card)) = (port.reach != Reach::Machine, card) {
        lines.push(Line::styled(format!("b : le bloquer sur {card}, à l'essai 15 s."), DIM));
    }
    target.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inside);
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::ports;
    use crate::service::Failure;
    use std::time::Instant;

    pub fn with(count: u32) -> View {
        let mut view = View::default();
        if count > 0 {
            let failure = (count > 1).then_some(Failure::Absent);
            let report = Report {
                ports: ports::tests::ports(),
                failure,
                all_named: count == 1,
                complete: count == 1,
            };
            view.task.last = Some((Instant::now(), Ok(report)));
        }
        view
    }

    #[test]
    fn a_port_open_to_others_can_be_blocked() {
        let mut view = with(1);
        let Ok(Request::Add { rule }) = view.block(Some("eno1")) else { panic!("not blocked") };
        assert!(rule.check().is_ok());
        assert!(matches!(rule, Rule::Traffic { port: Some(22), protocol: Some(Kind::Tcp), .. }));
        assert!(view.block(None).is_err());
        view.pick(3);
        assert!(view.block(Some("eno1")).is_err());
        view.select(true);
        assert_eq!(view.position(), 3);
    }
}
