//! Page "Trames": each frame of a card, as it passes.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use netscope_proto::Frame as Captured;
use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{
    ACCENT, Clicks, DIM, GOOD, RECEIVED, SENT, STRONG, Target, WARNING, keys, list, marker, panel,
    row, split, title,
};
use crate::capture::{Capture, save_later};
use crate::decode::{dump, summary};
use crate::text::{shorten, size};

const MESSAGE_TIME: Duration = Duration::from_secs(8);
const PAGE: usize = 10;
const MAX_FILTER: usize = 60;

#[derive(Default)]
pub struct View {
    capture: Capture,
    /// Number of a frame. None follows the last one.
    selected: Option<u64>,
    /// In lower case. Empty shows everything.
    filter: String,
    /// The filter being typed.
    typed: Option<String>,
    /// Numbers of the frames that the filter accepts, if there is one.
    accepted: VecDeque<u64>,
    /// The next frame to try.
    next: u64,
    saving: Option<Receiver<String>>,
    message: Option<(Instant, String)>,
}

impl View {
    pub fn is_running(&self) -> bool {
        self.capture.is_running()
    }

    pub fn is_typing(&self) -> bool {
        self.typed.is_some()
    }

    /// When the option is turned off.
    pub fn close(&mut self) {
        *self = Self::default();
    }

    /// Takes what came. Returns whether something changed.
    pub fn work(&mut self) -> bool {
        let changed = self.capture.poll();
        self.accept_new();
        let saved = match self.saving.as_ref().map(Receiver::try_recv) {
            None | Some(Err(TryRecvError::Empty)) => return changed,
            Some(Ok(text)) => text,
            Some(Err(TryRecvError::Disconnected)) => "enregistrement impossible".into(),
        };
        self.message = Some((Instant::now(), saved));
        self.saving = None;
        true
    }

    fn accept_new(&mut self) {
        while self.accepted.front().is_some_and(|&number| number < self.capture.first) {
            self.accepted.pop_front();
        }
        if self.filter.is_empty() {
            return;
        }
        for number in self.next.max(self.capture.first)..self.capture.end() {
            let accepts = self.capture.get(number).is_some_and(|frame| {
                let told = summary(frame);
                let text = format!("{} {} {} {}", told.protocol, told.from, told.to, told.info);
                text.to_lowercase().contains(&self.filter)
            });
            if accepts {
                self.accepted.push_back(number);
            }
        }
        self.next = self.capture.end();
    }

    fn set_filter(&mut self, filter: &str) {
        self.filter = filter.trim().to_lowercase();
        self.accepted.clear();
        self.next = 0;
        self.accept_new();
    }

    /// Of the frames that the filter accepts.
    fn count(&self) -> usize {
        if self.filter.is_empty() {
            usize::try_from(self.capture.end() - self.capture.first).unwrap_or(usize::MAX)
        } else {
            self.accepted.len()
        }
    }

    fn at(&self, position: usize) -> Option<(u64, &Arc<Captured>)> {
        let number = if self.filter.is_empty() {
            self.capture.first + position as u64
        } else {
            *self.accepted.get(position)?
        };
        Some((number, self.capture.get(number)?))
    }

    /// Of the selected frame, or of the nearest one that is left.
    fn position(&self) -> usize {
        let last = self.count().saturating_sub(1);
        let Some(number) = self.selected else { return last };
        let position = if self.filter.is_empty() {
            usize::try_from(number.saturating_sub(self.capture.first)).unwrap_or(last)
        } else {
            self.accepted.partition_point(|&accepted| accepted < number)
        };
        position.min(last)
    }

    pub fn pick(&mut self, position: usize) {
        // At the end, new frames are followed again.
        let is_last = position + 1 >= self.count();
        self.selected = self.at(position).filter(|_| !is_last).map(|(number, _)| number);
    }

    fn save(&mut self) {
        let frames: Vec<_> =
            (0..self.count()).filter_map(|i| Some(Arc::clone(self.at(i)?.1))).collect();
        if frames.is_empty() {
            self.message = Some((Instant::now(), "rien à enregistrer".into()));
        } else if self.saving.is_none() {
            self.saving = Some(save_later(frames));
        }
    }

    /// Returns false for a key that is not for this page. `card` is the one to
    /// capture.
    pub fn handle(&mut self, key: KeyCode, card: Option<&str>) -> bool {
        if let Some(typed) = &mut self.typed {
            match key {
                KeyCode::Char(letter) if typed.chars().count() < MAX_FILTER => typed.push(letter),
                KeyCode::Backspace => _ = typed.pop(),
                KeyCode::Enter => {
                    let typed = self.typed.take().unwrap_or_default();
                    self.set_filter(&typed);
                }
                KeyCode::Esc => self.typed = None,
                _ => {}
            }
            return true;
        }
        let position = self.position();
        match key {
            KeyCode::Char(' ') if self.is_running() => self.capture.stop(),
            KeyCode::Char(' ') => {
                if let Some(card) = card {
                    self.capture.start(card);
                    (self.selected, self.next) = (None, 0);
                    self.accepted.clear();
                }
            }
            KeyCode::Char('/') => self.typed = Some(self.filter.clone()),
            KeyCode::Char('s') => self.save(),
            KeyCode::Up => self.pick(position.saturating_sub(1)),
            KeyCode::Down => self.pick(position + 1),
            KeyCode::PageUp => self.pick(position.saturating_sub(PAGE)),
            KeyCode::PageDown => self.pick(position + PAGE),
            KeyCode::Home => self.pick(0),
            KeyCode::End => self.selected = None,
            KeyCode::Esc => self.set_filter(""),
            _ => return false,
        }
        true
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        if self.is_typing() {
            return vec![("Entrée", "filtrer"), ("Échap", "annuler")];
        }
        let action = if self.is_running() { "arrêter" } else { "capturer" };
        vec![("espace", action), ("/", "filtrer"), ("s", "enregistrer"), ("Fin", "suivre")]
    }

    /// The lines under the list.
    fn notes(&self) -> Vec<Line<'static>> {
        let mut notes = Vec::new();
        if let Some(typed) = &self.typed {
            notes.push(Line::from(vec![
                Span::styled("Filtre : ", ACCENT),
                Span::raw(typed.clone()),
                Span::styled("█", ACCENT),
            ]));
            notes.push(Line::styled("Exemples : dns   192.168.1.254   :443   syn", DIM));
        } else if !self.filter.is_empty() {
            let text = format!("Filtre : {}  (Échap pour l'enlever)", self.filter);
            notes.push(Line::styled(text, ACCENT));
        }
        if self.capture.missed > 0 {
            let text = format!("▲ {} trames manquées : trop rapide", self.capture.missed);
            notes.push(Line::styled(text, WARNING));
        }
        if self.capture.first > 0 {
            let text = format!("▲ Mémoire pleine : {} anciennes oubliées", self.capture.first);
            notes.push(Line::styled(text, WARNING));
        }
        if let Some((_, text)) =
            self.message.as_ref().filter(|(since, _)| since.elapsed() < MESSAGE_TIME)
        {
            notes.push(Line::styled(text.clone(), GOOD));
        }
        notes
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, card: Option<&str>, clicks: &mut Clicks) {
        let count = self.count();
        let selected = self.position();
        let (top, side) = if count > 0 { split(area, area.height, 11) } else { (area, None) };
        let state = if self.capture.is_started() {
            Span::styled("● en cours", WARNING)
        } else if self.is_running() {
            Span::styled("démarrage…", DIM)
        } else {
            Span::styled("arrêtée", DIM)
        };
        let plural = if count > 1 { "s" } else { "" };
        let corner = Line::from(vec![Span::styled(format!("{count} trame{plural}  "), DIM), state]);
        let card_shown = if self.is_running() || count > 0 {
            self.capture.card.as_str()
        } else {
            card.unwrap_or_default()
        };
        let name = Line::from(vec![
            Span::styled("Trames", ACCENT),
            Span::styled(format!("  {}", shorten(card_shown, 16)), DIM),
        ]);
        let inside = panel(target, top, name, corner);
        let notes = self.notes();
        let height = u16::try_from(notes.len()).unwrap_or(u16::MAX);
        let [rows, below] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(height)]).areas(inside);
        target.render_widget(Paragraph::new(notes), below);
        if count == 0 {
            let text = self.nothing(card);
            target.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }), rows);
            return;
        }
        let origin = self.capture.origin;
        let line = |i: usize| {
            self.at(i).map_or_else(Line::default, |(_, frame)| {
                frame_line(frame, origin, i == selected, rows.width.into())
            })
        };
        list(target, rows, (count, selected, "trame"), line, Target::Row, clicks);
        if let (Some(side), Some((number, frame))) = (side, self.at(selected)) {
            draw_details(target, side, number, frame);
        }
    }

    fn nothing(&self, card: Option<&str>) -> Vec<Line<'static>> {
        if let Some(failure) = &self.capture.failure {
            return vec![Line::styled(format!("▲ {failure}."), WARNING)];
        }
        if self.is_running() || !self.filter.is_empty() {
            return vec![Line::styled("Aucune trame pour l'instant.", DIM)];
        }
        let Some(card) = card else {
            return vec![Line::styled("Aucune carte réseau.", DIM)];
        };
        vec![
            Line::from(format!("Montre chaque trame de {card}, la carte choisie dans Accueil.")),
            Line::default(),
            keys(&[("espace", "commencer")]),
            Line::default(),
            Line::styled("Rien n'est écrit sur le disque sans la touche s.", DIM),
        ]
    }
}

/// Seconds since the first frame: "12,345".
fn moment(frame: &Captured, origin: u64) -> String {
    let milliseconds = frame.time.saturating_sub(origin) / 1_000_000;
    format!("{},{:03}", milliseconds / 1000, milliseconds % 1000)
}

fn frame_line(frame: &Captured, origin: u64, selected: bool, width: usize) -> Line<'static> {
    const INFO: usize = 26;
    let told = summary(frame);
    let way = if frame.outgoing { &SENT } else { &RECEIVED };
    // The other machine: the arrow tells the rest.
    let other = if frame.outgoing { told.to } else { told.from };
    let left = vec![
        marker(selected),
        Span::styled(format!("{:>8} ", moment(frame, origin)), DIM),
        Span::styled(format!("{} ", way.arrow), way.text),
        Span::styled(format!("{:<5}", told.protocol), STRONG),
    ];
    let used: usize = left.iter().map(Span::width).sum();
    let mut right = vec![Span::styled(format!("{:>9}", size(frame.length.into())), DIM)];
    let mut room = width.saturating_sub(used + 9);
    if room >= 2 * INFO {
        room -= INFO + 1;
        right.insert(0, Span::raw(format!(" {:<INFO$}", shorten(&told.info, INFO))));
    } else {
        // One text for both.
        let text = shorten(&format!("{other}  {}", told.info), room);
        return row([left, vec![Span::raw(text)]].concat(), right, width, selected);
    }
    row([left, vec![Span::raw(shorten(&other, room))]].concat(), right, width, selected)
}

fn draw_details(target: &mut Frame, area: Rect, number: u64, frame: &Captured) {
    let told = summary(frame);
    let corner = Line::styled(format!("n° {}", number + 1), DIM);
    let inside = panel(target, area, title("Contenu"), corner);
    let width = usize::from(inside.width);
    let fact = |name: &str, text: &str| {
        Line::from(vec![
            Span::styled(format!("{name:<8}"), DIM),
            Span::raw(shorten(text, width.saturating_sub(8))),
        ])
    };
    let captured = frame.bytes.len();
    let bytes = if captured < usize::try_from(frame.length).unwrap_or(0) {
        format!("{} octets, dont {captured} gardés", frame.length)
    } else {
        format!("{captured} octets")
    };
    let mut lines = vec![
        fact("De", &told.from),
        fact("Vers", &told.to),
        fact(told.protocol, &told.info),
        fact("Taille", &bytes),
        Line::default(),
    ];
    let room = usize::from(inside.height).saturating_sub(lines.len());
    let size = if width >= 8 + 4 * 16 { 16 } else { 8 };
    let whole = captured.div_ceil(size);
    // The last line tells what does not fit.
    let shown = if whole > room { room.saturating_sub(1) } else { whole };
    lines.extend(
        dump(&frame.bytes, size, shown)
            .into_iter()
            .map(|line| Line::styled(shorten(&line, width), Style::new())),
    );
    if whole > shown {
        let text = format!("… {} octets de plus dans le fichier", captured - shown * size);
        lines.push(Line::styled(text, DIM));
    }
    target.render_widget(Paragraph::new(lines), inside);
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::capture;
    use crate::decode::tests::packet;

    pub fn with(count: u32) -> View {
        let frames = (0..count).map(|i| {
            let content = [200, 0, 0, 53, 0, 30, 0, 0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let mut frame = if i % 3 == 0 { packet(17, &content) } else { packet(1, &[8; 1500]) };
            frame.time = u64::from(i) * 1_000_000;
            frame.outgoing = i % 2 == 0;
            frame
        });
        View { capture: capture::tests::with(frames.collect()), ..View::default() }
    }

    #[test]
    fn the_filter_keeps_the_place_and_the_end_is_followed() {
        let mut view = with(30);
        assert_eq!((view.count(), view.position()), (30, 29));
        view.handle(KeyCode::Home, None);
        view.handle(KeyCode::Down, None);
        assert_eq!(view.selected, Some(1));
        view.handle(KeyCode::Char('/'), None);
        "DNS".chars().for_each(|letter| _ = view.handle(KeyCode::Char(letter), None));
        assert_eq!(view.count(), 30);
        view.handle(KeyCode::Enter, None);
        // Number 1 is not accepted: number 3 is the next one.
        assert_eq!((view.count(), view.at(view.position()).unwrap().0), (10, 3));
        view.handle(KeyCode::End, None);
        assert_eq!(view.at(view.position()).unwrap().0, 27);
        view.handle(KeyCode::Esc, None);
        assert_eq!(view.count(), 30);
    }
}
