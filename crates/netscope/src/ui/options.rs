//! What the user can add to the basic tool, over any page.

use std::time::{Duration, Instant};

use netscope_proto::{Choice, Options, Request};
use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Clear;

use super::theme::{
    Clicks, DIM, GOOD, SELECTED, STRONG, Target, WARNING, marker, text_panel, wrapped_height,
};

const CHOICES: [(Choice, &str, &[&str]); 4] = [
    (
        Choice::History,
        "Historique des programmes",
        &[
            "Qui a utilisé le réseau, sur 30 jours : ni adresse, ni contenu.",
            "Éteint : tout est effacé.",
        ],
    ),
    (
        Choice::Capture,
        "Trames",
        &[
            "Une page de plus : voir chaque trame, enregistrer pour Wireshark.",
            "Montre ce qui n'est pas chiffré, de tous les utilisateurs.",
        ],
    ),
    (
        Choice::Names,
        "Noms des sites",
        &[
            "À côté des adresses. Lus dans ce qui passe, sans rien demander.",
            "Gardés en mémoire seulement, jamais sur le disque.",
        ],
    ),
    (
        Choice::PublicAddress,
        "IP publique",
        &["Dans la page Réseau. Demandée à Cloudflare chaque minute."],
    ),
];
const CONFIRM_TIME: Duration = Duration::from_secs(4);

#[derive(Default)]
pub struct View {
    pub shown: bool,
    selected: usize,
    /// The first press that turns the history off, and so erases it.
    erasing: Option<Instant>,
}

impl View {
    /// `options` is None without the service, which keeps them.
    pub fn handle(&mut self, key: KeyCode, options: Option<Options>) -> Option<Request> {
        match key {
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => self.selected = (self.selected + 1).min(CHOICES.len() - 1),
            KeyCode::Char(' ') | KeyCode::Enter => return self.toggle(options?),
            KeyCode::Char('o' | 'q') | KeyCode::Esc => self.shown = false,
            _ => {}
        }
        self.erasing = None;
        None
    }

    pub fn pick(&mut self, wanted: usize) {
        self.selected = wanted.min(CHOICES.len() - 1);
    }

    fn is_confirming(&self) -> bool {
        self.erasing.is_some_and(|since| since.elapsed() < CONFIRM_TIME)
    }

    fn toggle(&mut self, options: Options) -> Option<Request> {
        let option = CHOICES[self.selected].0;
        let on = !options.has(option);
        if option == Choice::History && !on && !self.is_confirming() {
            self.erasing = Some(Instant::now());
            return None;
        }
        self.erasing = None;
        Some(Request::SetOption { option, on })
    }

    pub fn draw(
        &self,
        target: &mut Frame,
        area: Rect,
        options: Option<Options>,
        clicks: &mut Clicks,
    ) {
        let mut text = Vec::new();
        let mut rows = Vec::new();
        for (i, (choice, name, about)) in CHOICES.iter().enumerate() {
            let on = options.is_some_and(|options| options.has(*choice));
            let state = if on { Span::styled("● ", GOOD) } else { Span::styled("○ ", DIM) };
            let selected = i == self.selected;
            let line = Line::from(vec![marker(selected), state, Span::styled(*name, STRONG)]);
            rows.push(text.len());
            text.push(if selected { line.style(SELECTED) } else { line });
            text.extend(about.iter().map(|line| Line::styled(format!("    {line}"), DIM)));
        }
        text.push(Line::default());
        text.push(match options {
            None => Line::styled("▲ Les options demandent le service netscoped.", WARNING),
            Some(_) if self.is_confirming() => {
                Line::styled("▲ Encore espace pour éteindre et tout effacer.", WARNING)
            }
            Some(_) => Line::styled("espace : allumer ou éteindre    o : fermer", DIM),
        });
        let width = area.width.min(74);
        let height = wrapped_height(&text, width).min(area.height);
        let place = area.centered(Constraint::Length(width), Constraint::Length(height));
        // In a window so narrow that lines wrap, a click would miss its row.
        if text.iter().all(|line| line.width() + 4 <= width.into()) {
            for (i, row) in rows.into_iter().enumerate() {
                let y = place.y + 1 + u16::try_from(row).unwrap_or(0);
                clicks.push((Rect { y, height: 1, ..place }.intersection(place), Target::Row(i)));
            }
        }
        target.render_widget(Clear, place);
        text_panel(target, place, "Options", text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_history_is_turned_off_only_when_asked_twice() {
        let mut view = View::default();
        let mut options = Options::default();
        let space = KeyCode::Char(' ');
        let set = |option, on| Some(Request::SetOption { option, on });
        assert_eq!(view.handle(space, Some(options)), set(Choice::History, true));
        options.history = true;
        assert_eq!(view.handle(space, Some(options)), None);
        // Something else in between: the question is asked again.
        view.handle(KeyCode::Down, Some(options));
        view.handle(KeyCode::Up, Some(options));
        assert_eq!(view.handle(space, Some(options)), None);
        assert_eq!(view.handle(space, Some(options)), set(Choice::History, false));
        view.handle(KeyCode::Down, Some(options));
        assert_eq!(view.handle(space, Some(options)), set(Choice::Capture, true));
        assert_eq!(view.handle(space, None), None);
    }
}
