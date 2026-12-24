//! The settings, over any page: what the user can add to the basic tool, and
//! how the screen looks.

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
use crate::lang::{self, Language, Words, tr, words};
use crate::settings::{Settings, Theme};
use crate::text::end_of;

/// Each option, its name, and what turning it on means.
const CHOICES: [(Choice, Words, Words); 4] = [
    (
        Choice::History,
        ("Historique des programmes", "History of programs"),
        ("30 jours, sans adresse ni contenu", "30 days, no address nor content"),
    ),
    (
        Choice::Capture,
        ("Trames", "Frames"),
        ("montre chaque trame, contenu compris", "shows each frame, with its content"),
    ),
    (
        Choice::Names,
        ("Noms des sites", "Names of sites"),
        ("gardés en mémoire seulement", "kept in memory only"),
    ),
    (
        Choice::PublicAddress,
        ("IP publique", "Public IP"),
        ("demandée à Cloudflare chaque minute", "asked to Cloudflare every minute"),
    ),
];
const THEMES: [(Theme, Words); 4] = [
    (Theme::Night, ("nuit", "night")),
    (Theme::Light, ("clair, pour un fond blanc", "light, for a white background")),
    (Theme::Forest, ("forêt", "forest")),
    (Theme::Plain, ("sobre, presque sans couleur", "plain, nearly without colour")),
];
/// Rows after those of the service.
const LANGUAGE: usize = CHOICES.len();
const THEME: usize = LANGUAGE + 1;
const FOLDER: usize = THEME + 1;
const ROWS: usize = FOLDER + 1;
const MAX_FOLDER: usize = 200;

const CONFIRM_TIME: Duration = Duration::from_secs(4);

#[derive(Default)]
pub struct View {
    pub shown: bool,
    selected: usize,
    /// The first press that turns the history off, and so erases it.
    erasing: Option<Instant>,
    pub settings: Settings,
    /// The folder being typed.
    typed: Option<String>,
    error: Option<String>,
}

impl View {
    /// `options` is None without the service, which keeps them.
    pub fn handle(&mut self, key: KeyCode, options: Option<Options>) -> Option<Request> {
        self.error = None;
        if self.typed.is_some() {
            self.type_folder(key);
            return None;
        }
        match key {
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => self.selected = (self.selected + 1).min(ROWS - 1),
            KeyCode::Char(' ') | KeyCode::Enter | KeyCode::Left | KeyCode::Right
                if self.selected == LANGUAGE =>
            {
                self.change_language();
            }
            KeyCode::Left if self.selected == THEME => self.change_theme(THEMES.len() - 1),
            KeyCode::Char(' ') | KeyCode::Enter | KeyCode::Right if self.selected == THEME => {
                self.change_theme(1);
            }
            KeyCode::Char(' ') | KeyCode::Enter if self.selected == FOLDER => {
                self.typed = Some(self.settings.folder.clone());
            }
            KeyCode::Char(' ') | KeyCode::Enter => return self.toggle(options?),
            KeyCode::Char('o' | 'q') | KeyCode::Esc => self.shown = false,
            _ => {}
        }
        self.erasing = None;
        None
    }

    pub fn pick(&mut self, wanted: usize) {
        self.selected = wanted.min(ROWS - 1);
        self.typed = None;
    }

    fn change_language(&mut self) {
        self.settings.language = match self.settings.language {
            Language::French => Language::English,
            Language::English => Language::French,
        };
        lang::set(self.settings.language);
        self.keep();
    }

    fn change_theme(&mut self, by: usize) {
        let now = THEMES.iter().position(|(theme, _)| *theme == self.settings.theme).unwrap_or(0);
        self.settings.theme = THEMES[(now + by) % THEMES.len()].0;
        self.keep();
    }

    fn type_folder(&mut self, key: KeyCode) {
        let Some(typed) = &mut self.typed else { return };
        match key {
            KeyCode::Char(letter) if typed.chars().count() < MAX_FOLDER => typed.push(letter),
            KeyCode::Backspace => _ = typed.pop(),
            KeyCode::Esc => self.typed = None,
            KeyCode::Enter => {
                let next = Settings { folder: typed.trim().to_owned(), ..self.settings.clone() };
                // Until it is right, it stays to be corrected.
                match next.folder() {
                    Ok(_) => {
                        (self.settings, self.typed) = (next, None);
                        self.keep();
                    }
                    Err(reason) => self.error = Some(reason),
                }
            }
            _ => {}
        }
    }

    fn keep(&mut self) {
        // The change is on the screen anyway, until the end.
        self.error = self
            .settings
            .write()
            .err()
            .map(|error| tr!("non enregistré : {error}", "not saved: {error}"));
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
            let line = Line::from(vec![
                marker(selected),
                state,
                Span::styled(format!("{:<27}", words(*name)), STRONG),
                Span::styled(words(*about), DIM),
            ]);
            rows.push(text.len());
            text.push(if selected { line.style(SELECTED) } else { line });
        }
        text.push(Line::default());
        let theme = THEMES.iter().find(|(theme, _)| *theme == self.settings.theme);
        let folder = match (&self.typed, self.settings.folder.as_str()) {
            (Some(typed), _) => format!("{}█", end_of(typed, 40)),
            (None, "") => tr("dossier personnel", "home folder").into(),
            (None, folder) => end_of(folder, 40),
        };
        let values = [
            // In both languages, for who does not read the current one.
            ("Langue / Language", format!("‹ {} ›", tr("français", "English"))),
            (tr("Thème", "Theme"), format!("‹ {} ›", theme.map_or("", |(_, name)| words(*name)))),
            (tr("Dossier des trames", "Frames folder"), folder),
        ];
        for (i, (name, value)) in (LANGUAGE..).zip(values) {
            let selected = i == self.selected;
            let line = Line::from(vec![
                marker(selected),
                Span::styled(format!("{name:<20}"), STRONG),
                Span::raw(value),
            ]);
            rows.push(text.len());
            text.push(if selected { line.style(SELECTED) } else { line });
        }
        text.push(Line::default());
        text.push(match options {
            _ if self.error.is_some() => {
                Line::styled(format!("▲ {}", self.error.clone().unwrap_or_default()), WARNING)
            }
            _ if self.typed.is_some() => Line::styled(
                tr(
                    "Entrée : garder    Échap : annuler    vide : dossier personnel",
                    "Enter: keep    Esc: cancel    empty: home folder",
                ),
                DIM,
            ),
            _ if matches!(self.selected, LANGUAGE | THEME) => {
                Line::styled(tr("←→ : changer    o : fermer", "←→: change    o: close"), DIM)
            }
            _ if self.selected == FOLDER => {
                Line::styled(tr("Entrée : changer    o : fermer", "Enter: change    o: close"), DIM)
            }
            None => Line::styled(
                tr(
                    "▲ Les options demandent le service netscoped.",
                    "▲ The options need the netscoped service.",
                ),
                WARNING,
            ),
            Some(_) if self.is_confirming() => Line::styled(
                tr(
                    "▲ Encore espace pour éteindre et tout effacer.",
                    "▲ Space again to turn off and erase everything.",
                ),
                WARNING,
            ),
            Some(_) => Line::styled(
                tr(
                    "espace : allumer ou éteindre    o : fermer",
                    "space: turn on or off    o: close",
                ),
                DIM,
            ),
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
        text_panel(target, place, tr("Paramètres", "Settings"), text);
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

    #[test]
    fn the_language_changes_at_once() {
        let mut view = View { selected: LANGUAGE, ..View::default() };
        // As change_language(), without writing in the home directory.
        assert_eq!(tr("oui", "yes"), "oui");
        view.settings.language = Language::English;
        lang::set(view.settings.language);
        assert_eq!((tr("oui", "yes"), tr!("{}", "{}!", 1)), ("yes", "1!".into()));
        assert_eq!(crate::text::size(88_340.0), "88.3 kB");
        lang::set(Language::French);
    }

    #[test]
    fn a_wrong_folder_waits_to_be_corrected() {
        let mut view = View { shown: true, selected: FOLDER, ..View::default() };
        view.handle(KeyCode::Enter, None);
        // Letters that are keys elsewhere.
        "/oq".chars().for_each(|letter| _ = view.handle(KeyCode::Char(letter), None));
        view.handle(KeyCode::Enter, None);
        assert_eq!((view.typed.as_deref(), view.error.is_some()), (Some("/oq"), true));
        view.handle(KeyCode::Esc, None);
        assert!(view.shown && view.typed.is_none() && view.settings == Settings::default());
    }
}
