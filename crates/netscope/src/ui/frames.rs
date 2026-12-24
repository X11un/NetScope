//! Page tr("Trames", "Frames"): each frame of a card, as it passes.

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
use ratatui::widgets::{Clear, Paragraph, Wrap};

use super::theme::{
    ACCENT, Clicks, DIM, GOOD, RECEIVED, SENT, STRONG, Target, WARNING, list, marker, panel, row,
    split, title,
};
use crate::capture::{Capture, save_later};
use crate::decode::{Summary, dump, summary};
use crate::filter::{self, Filter, GUIDE, MAX_FILTER};
use crate::lang::{tr, words};
use crate::names::Names;
use crate::settings::Settings;
use crate::text::{end_of, shorten, size};

const MESSAGE_TIME: Duration = Duration::from_secs(8);
const PAGE: usize = 10;

#[derive(Default)]
pub struct View {
    capture: Capture,
    /// Number of a frame. None follows the last one.
    selected: Option<u64>,
    /// None shows everything.
    filter: Option<Filter>,
    /// The filter being typed.
    typed: Option<String>,
    /// The selected row of the guide, while it is shown.
    guide: Option<usize>,
    /// Numbers of the frames that the filter accepts, if there is one.
    accepted: VecDeque<u64>,
    /// The next frame to try.
    next: u64,
    /// Of the names, when frames were accepted.
    revision: u64,
    saving: Option<Receiver<String>>,
    message: Option<(Instant, String)>,
}

impl View {
    pub fn is_running(&self) -> bool {
        self.capture.is_running()
    }

    pub fn is_typing(&self) -> bool {
        self.typed.is_some() || self.guide.is_some()
    }

    /// When the option is turned off.
    pub fn close(&mut self) {
        *self = Self::default();
    }

    /// Takes what came. Returns whether something changed.
    pub fn work(&mut self, names: &Names) -> bool {
        let changed = self.capture.poll();
        if self.revision != names.revision {
            self.revision = names.revision;
            if self.filter.as_ref().is_some_and(Filter::uses_names) {
                self.accepted.clear();
                self.next = 0;
            }
        }
        self.accept_new(names);
        let saved = match self.saving.as_ref().map(Receiver::try_recv) {
            None | Some(Err(TryRecvError::Empty)) => return changed,
            Some(Ok(text)) => text,
            Some(Err(TryRecvError::Disconnected)) => {
                tr("enregistrement impossible", "cannot save").into()
            }
        };
        self.message = Some((Instant::now(), saved));
        self.saving = None;
        true
    }

    fn accept_new(&mut self, names: &Names) {
        while self.accepted.front().is_some_and(|&number| number < self.capture.first) {
            self.accepted.pop_front();
        }
        let Some(filter) = &self.filter else { return };
        for number in self.next.max(self.capture.first)..self.capture.end() {
            let frame = self.capture.get(number);
            let accepts = frame.is_some_and(|frame| filter.accepts(frame, &summary(frame), names));
            if accepts {
                self.accepted.push_back(number);
            }
        }
        self.next = self.capture.end();
    }

    /// The next `work()` looks at the frames again.
    fn set_filter(&mut self, filter: Option<Filter>) {
        self.filter = filter;
        self.accepted.clear();
        self.next = 0;
    }

    /// Of the frames that the filter accepts.
    fn count(&self) -> usize {
        if self.filter.is_none() {
            usize::try_from(self.capture.end() - self.capture.first).unwrap_or(usize::MAX)
        } else {
            self.accepted.len()
        }
    }

    fn at(&self, position: usize) -> Option<(u64, &Arc<Captured>)> {
        let number = if self.filter.is_none() {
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
        let position = if self.filter.is_none() {
            usize::try_from(number.saturating_sub(self.capture.first)).unwrap_or(last)
        } else {
            self.accepted.partition_point(|&accepted| accepted < number)
        };
        position.min(last)
    }

    pub fn pick(&mut self, position: usize) {
        if self.guide.is_some() {
            self.guide = Some(position.min(GUIDE.len() - 1));
            return self.handle_guide(KeyCode::Enter);
        }
        // At the end, new frames are followed again.
        let is_last = position + 1 >= self.count();
        self.selected = self.at(position).filter(|_| !is_last).map(|(number, _)| number);
    }

    fn save(&mut self, settings: &Settings) {
        let frames: Vec<_> =
            (0..self.count()).filter_map(|i| Some(Arc::clone(self.at(i)?.1))).collect();
        if frames.is_empty() {
            self.message =
                Some((Instant::now(), tr("rien à enregistrer", "nothing to save").into()));
        } else if self.saving.is_none() {
            match settings.folder() {
                Ok(folder) => self.saving = Some(save_later(frames, folder)),
                Err(reason) => {
                    let text = tr!(
                        "▲ rien n'est enregistré, {reason} : touche o",
                        "▲ nothing is saved, {reason}: press o"
                    );
                    self.message = Some((Instant::now(), text));
                }
            }
        }
    }

    /// Returns false for a key that is not for this page. `card` is the one to
    /// capture.
    pub fn handle(&mut self, key: KeyCode, card: Option<&str>, settings: &Settings) -> bool {
        if self.guide.is_some() {
            self.handle_guide(key);
            return true;
        }
        if let Some(typed) = &mut self.typed {
            match key {
                // In a quoted text, it is only a character.
                KeyCode::Char('?') if typed.matches('"').count() % 2 == 0 => self.guide = Some(0),
                KeyCode::Char(letter) if typed.chars().count() < MAX_FILTER => typed.push(letter),
                KeyCode::Backspace => _ = typed.pop(),
                KeyCode::Tab => {
                    let (word, found) = filter::completions(typed);
                    if let Some(first) = found.first() {
                        // As far as they all agree.
                        let same =
                            |end: &usize| found.iter().all(|w| w.get(..*end) == first.get(..*end));
                        let end = (word.len()..=first.len()).rev().find(same).unwrap_or(0);
                        let start = typed.len() - word.len();
                        typed.replace_range(start.., &first[..end.max(word.len())]);
                    }
                }
                // Until it is right, it stays to be corrected.
                KeyCode::Enter => {
                    if let Ok(filter) = filter::parse(typed) {
                        self.typed = None;
                        self.set_filter(filter);
                    }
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
            KeyCode::Char('/') => self.typed = Some(self.filter_text().to_owned()),
            KeyCode::Char('h') => self.guide = Some(0),
            KeyCode::Char('s') => self.save(settings),
            KeyCode::Up => self.pick(position.saturating_sub(1)),
            KeyCode::Down => self.pick(position + 1),
            KeyCode::PageUp => self.pick(position.saturating_sub(PAGE)),
            KeyCode::PageDown => self.pick(position + PAGE),
            KeyCode::Home => self.pick(0),
            KeyCode::End => self.selected = None,
            KeyCode::Esc => self.set_filter(None),
            _ => return false,
        }
        true
    }

    fn filter_text(&self) -> &str {
        self.filter.as_ref().map_or("", |filter| &filter.text)
    }

    /// Adds the example to what is typed.
    fn handle_guide(&mut self, key: KeyCode) {
        let Some(row) = &mut self.guide else { return };
        match key {
            KeyCode::Up => *row = row.saturating_sub(1),
            KeyCode::Down => *row = (*row + 1).min(GUIDE.len() - 1),
            KeyCode::PageUp => *row = row.saturating_sub(PAGE),
            KeyCode::PageDown => *row = (*row + PAGE).min(GUIDE.len() - 1),
            KeyCode::Enter => {
                let example = words(GUIDE[*row].1);
                let before = self.typed.take().unwrap_or_else(|| self.filter_text().to_owned());
                self.typed = Some(filter::add(&before, example));
                self.guide = None;
            }
            KeyCode::Esc | KeyCode::Char('h' | 'q' | '?') => self.guide = None,
            _ => {}
        }
    }

    pub fn close_guide(&mut self) {
        self.guide = None;
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        if self.guide.is_some() {
            return vec![
                ("↑↓", tr("choisir", "choose")),
                (tr("Entrée", "Enter"), tr("ajouter au filtre", "add to the filter")),
                (tr("Échap", "Esc"), tr("fermer", "close")),
            ];
        }
        if self.typed.is_some() {
            return vec![
                (tr("Entrée", "Enter"), tr("filtrer", "filter")),
                ("Tab", tr("compléter", "complete")),
                ("?", tr("exemples", "examples")),
                (tr("Échap", "Esc"), tr("annuler", "cancel")),
            ];
        }
        let action =
            if self.is_running() { tr("arrêter", "stop") } else { tr("capturer", "capture") };
        vec![
            (tr("espace", "space"), action),
            ("/", tr("filtrer", "filter")),
            ("h", tr("aide filtres", "filter help")),
            ("s", tr("enregistrer", "save")),
            (tr("Fin", "End"), tr("suivre", "follow")),
        ]
    }

    /// The lines under the list.
    fn notes(&self, width: usize) -> Vec<Line<'static>> {
        let mut notes = Vec::new();
        if let Some(typed) = &self.typed {
            notes.push(Line::from(vec![
                Span::styled(tr("Filtre : ", "Filter: "), ACCENT),
                Span::raw(end_of(typed, width.saturating_sub(10))),
                Span::styled("█", ACCENT),
            ]));
            let (_, found) = filter::completions(typed);
            notes.push(match filter::parse(typed) {
                Ok(None) => Line::styled(
                    tr(
                        "Exemples : dns   ip.addr == 192.168.1.1   :443",
                        "Examples: dns   ip.addr == 192.168.1.1   :443",
                    ),
                    DIM,
                ),
                Ok(Some(_)) => Line::styled(tr("✓ Entrée pour filtrer", "✓ Enter to filter"), GOOD),
                Err(_) if !found.is_empty() => Line::styled(shorten(&found.join("  "), width), DIM),
                Err(reason) => Line::styled(shorten(&format!("▲ {reason}"), width), WARNING),
            });
        } else if self.filter.is_some() {
            let help = tr("  (Échap pour l'enlever)", "  (Esc to remove it)");
            let room = width.saturating_sub(9 + help.chars().count());
            let text =
                tr!("Filtre : {}{help}", "Filter: {}{help}", shorten(self.filter_text(), room));
            notes.push(Line::styled(text, ACCENT));
        }
        if self.capture.missed > 0 {
            let text = tr!(
                "▲ {} trames manquées : trop rapide",
                "▲ {} frames missed: too fast",
                self.capture.missed
            );
            notes.push(Line::styled(text, WARNING));
        }
        if self.capture.first > 0 {
            let text = tr!(
                "▲ Mémoire pleine : {} anciennes oubliées",
                "▲ Memory full: {} old ones forgotten",
                self.capture.first
            );
            notes.push(Line::styled(text, WARNING));
        }
        if let Some((_, text)) =
            self.message.as_ref().filter(|(since, _)| since.elapsed() < MESSAGE_TIME)
        {
            notes.push(Line::styled(text.clone(), GOOD));
        }
        notes
    }

    pub fn draw(
        &self,
        target: &mut Frame,
        area: Rect,
        card: Option<&str>,
        names: &Names,
        clicks: &mut Clicks,
    ) {
        let count = self.count();
        let selected = self.position();
        let (top, side) = if count > 0 { split(area, area.height, 11) } else { (area, None) };
        let state = if self.capture.is_started() {
            Span::styled(tr("● en cours", "● running"), WARNING)
        } else if self.is_running() {
            Span::styled(tr("démarrage…", "starting…"), DIM)
        } else {
            Span::styled(tr("arrêtée", "stopped"), DIM)
        };
        let plural = if count > 1 { "s" } else { "" };
        let corner = Line::from(vec![
            Span::styled(tr!("{count} trame{plural}  ", "{count} frame{plural}  "), DIM),
            state,
        ]);
        let card_shown = if self.is_running() || count > 0 {
            self.capture.card.as_str()
        } else {
            card.unwrap_or_default()
        };
        let name = Line::from(vec![
            Span::styled(tr("Trames", "Frames"), ACCENT),
            Span::styled(format!("  {}", shorten(card_shown, 16)), DIM),
        ]);
        let inside = panel(target, top, name, corner);
        let notes = self.notes(inside.width.into());
        let height = u16::try_from(notes.len()).unwrap_or(u16::MAX);
        let [rows, below] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(height)]).areas(inside);
        target.render_widget(Paragraph::new(notes), below);
        if count == 0 {
            let text = self.nothing(card);
            target.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }), rows);
            return self.draw_guide(target, area, clicks);
        }
        let origin = self.capture.origin;
        let line = |i: usize| {
            self.at(i).map_or_else(Line::default, |(_, frame)| {
                frame_line(frame, origin, i == selected, rows.width.into(), names)
            })
        };
        list(target, rows, (count, selected, tr("trame", "frame")), line, Target::Row, clicks);
        if let (Some(side), Some((number, frame))) = (side, self.at(selected)) {
            draw_details(target, side, number, frame, names);
        }
        self.draw_guide(target, area, clicks);
    }

    fn draw_guide(&self, target: &mut Frame, area: Rect, clicks: &mut Clicks) {
        let Some(selected) = self.guide else { return };
        clicks.clear();
        let width = area.width.min(78);
        let height = u16::try_from(GUIDE.len() + 2).unwrap_or(u16::MAX).min(area.height);
        let place = area.centered(Constraint::Length(width), Constraint::Length(height));
        target.render_widget(Clear, place);
        let rows = panel(
            target,
            place,
            title(tr("Filtres des trames", "Filters of frames")),
            Line::default(),
        );
        let line = |i: usize| {
            let (group, text, about) = GUIDE[i];
            let [group, text, about] = [group, text, about].map(words);
            let left = vec![
                marker(i == selected),
                Span::styled(format!("{group:<10}"), ACCENT),
                Span::raw(format!("{text:<32}")),
                Span::styled(about, DIM),
            ];
            row(left, Vec::new(), rows.width.into(), i == selected)
        };
        list(
            target,
            rows,
            (GUIDE.len(), selected, tr("exemple", "example")),
            line,
            Target::Row,
            clicks,
        );
    }

    fn nothing(&self, card: Option<&str>) -> Vec<Line<'static>> {
        if let Some(failure) = &self.capture.failure {
            return vec![Line::styled(format!("▲ {failure}."), WARNING)];
        }
        if self.is_running() || self.filter.is_some() {
            return vec![Line::styled(tr("Aucune trame pour l'instant.", "No frame yet."), DIM)];
        }
        let Some(card) = card else {
            return vec![Line::styled(tr("Aucune carte réseau.", "No network card."), DIM)];
        };
        vec![Line::from(tr!(
            "Montre chaque trame de {card}, la carte choisie dans Accueil.",
            "Shows each frame of {card}, the card chosen in Home."
        ))]
    }
}

/// Seconds since the first frame: "12,345".
fn moment(frame: &Captured, origin: u64) -> String {
    let milliseconds = frame.time.saturating_sub(origin) / 1_000_000;
    tr!("{},{:03}", "{}.{:03}", milliseconds / 1000, milliseconds % 1000)
}

/// The name of the sender (0) or of the receiver (1), with its port.
fn named(told: &Summary, end: usize, names: &Names) -> Option<String> {
    // The two ends of ARP are cards.
    let address = told.facts.addresses.filter(|_| told.facts.is_ip)?[end];
    let name = names.label(address)?;
    Some(match told.facts.ports {
        Some(ports) => format!("{name}:{}", ports[end]),
        None => name,
    })
}

fn frame_line(
    frame: &Captured,
    origin: u64,
    selected: bool,
    width: usize,
    names: &Names,
) -> Line<'static> {
    const INFO: usize = 26;
    let told = summary(frame);
    let way = if frame.outgoing { &SENT } else { &RECEIVED };
    // The other machine: the arrow tells the rest.
    let name = named(&told, frame.outgoing.into(), names);
    let address = if frame.outgoing { &told.to } else { &told.from };
    let other = name.as_ref().unwrap_or(address);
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
    row([left, vec![Span::raw(shorten(other, room))]].concat(), right, width, selected)
}

fn draw_details(target: &mut Frame, area: Rect, number: u64, frame: &Captured, names: &Names) {
    let told = summary(frame);
    let corner = Line::styled(tr!("n° {}", "no. {}", number + 1), DIM);
    let inside = panel(target, area, title(tr("Contenu", "Content")), corner);
    let width = usize::from(inside.width);
    let fact = |name: &str, text: &str| {
        Line::from(vec![
            Span::styled(format!("{name:<8}"), DIM),
            Span::raw(shorten(text, width.saturating_sub(8))),
        ])
    };
    let captured = frame.bytes.len();
    let bytes = if captured < usize::try_from(frame.length).unwrap_or(0) {
        tr!("{} octets, dont {captured} gardés", "{} bytes, {captured} kept", frame.length)
    } else {
        tr!("{captured} octets", "{captured} bytes")
    };
    let mut lines = vec![
        fact(tr("De", "From"), &told.from),
        fact(tr("Vers", "To"), &told.to),
        fact(told.protocol, &told.info),
        fact(tr("Taille", "Size"), &bytes),
    ];
    // All of them: several sites can share an address.
    let ends = told.facts.addresses.iter().flatten();
    let sites: Vec<_> = ends.flat_map(|end| names.all(*end)).map(String::as_str).collect();
    if !sites.is_empty() {
        lines.insert(2, fact("Site", &sites.join(", ")));
    }
    lines.push(Line::default());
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
        let text = tr!(
            "… {} octets de plus dans le fichier",
            "… {} more bytes in the file",
            captured - shown * size
        );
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
        view.handle(KeyCode::Home, None, &Settings::default());
        view.handle(KeyCode::Down, None, &Settings::default());
        assert_eq!(view.selected, Some(1));
        view.handle(KeyCode::Char('/'), None, &Settings::default());
        "DNS"
            .chars()
            .for_each(|letter| _ = view.handle(KeyCode::Char(letter), None, &Settings::default()));
        assert_eq!(view.count(), 30);
        view.handle(KeyCode::Enter, None, &Settings::default());
        view.work(&Names::default());
        // Number 1 is not accepted: number 3 is the next one.
        assert_eq!((view.count(), view.at(view.position()).unwrap().0), (10, 3));
        view.handle(KeyCode::End, None, &Settings::default());
        assert_eq!(view.at(view.position()).unwrap().0, 27);
        view.handle(KeyCode::Esc, None, &Settings::default());
        assert_eq!(view.count(), 30);
    }

    #[test]
    fn a_name_learned_late_changes_what_is_accepted() {
        let mut view = with(30);
        view.set_filter(filter::parse("ip.host == a.fr").unwrap());
        view.work(&Names::default());
        assert_eq!(view.count(), 0);
        let names = crate::names::tests::with("10.0.0.2", &["a.fr"]);
        view.work(&names);
        assert_eq!(view.count(), 30);
        let line = |i| frame_line(view.at(i).unwrap().1, 0, false, 100, &names).to_string();
        // Number 0 goes to it, number 3 comes from the other end.
        assert!(line(0).contains("a.fr:53") && line(3).contains("10.0.0.1:51200"));
    }

    #[test]
    fn examples_add_up_and_a_wrong_filter_waits() {
        let mut view = with(30);
        let press = |view: &mut View, key| _ = view.handle(key, None, &Settings::default());
        let typed = |view: &View| view.typed.clone().unwrap_or_default();
        press(&mut view, KeyCode::Char('h'));
        press(&mut view, KeyCode::Enter);
        assert_eq!(typed(&view), "dns");
        press(&mut view, KeyCode::Char('?'));
        press(&mut view, KeyCode::Down);
        press(&mut view, KeyCode::Enter);
        assert_eq!(typed(&view), "dns and tls");
        " and tcp.po".chars().for_each(|letter| press(&mut view, KeyCode::Char(letter)));
        press(&mut view, KeyCode::Tab);
        assert_eq!(typed(&view), "dns and tls and tcp.port");
        press(&mut view, KeyCode::Enter);
        assert_eq!((typed(&view).len(), view.count()), (24, 30));
        " == 53".chars().for_each(|letter| press(&mut view, KeyCode::Char(letter)));
        press(&mut view, KeyCode::Enter);
        view.work(&Names::default());
        assert_eq!((view.is_typing(), view.count()), (false, 0));
    }
}
