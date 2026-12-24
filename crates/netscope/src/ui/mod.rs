//! The interactive screen.

mod diagnostic;
mod filters;
mod form;
mod frames;
mod graph;
mod history;
mod home;
mod network;
mod options;
mod ports;
mod programs;
mod theme;

use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Clear;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::lang::{Words, tr, words};
use crate::link;
use crate::names::Names;
use crate::service::{Answer, Worker};
use crate::settings::Settings;
use crate::text::Unit;
use crate::traffic::Traffic;
use filters::Filters;
use netscope_proto::{Options, Request};
use theme::{ACCENT, ACTIVE, Clicks, DIM, Target, WARNING, keys, text_panel, wrapped_height};

const PERIOD: Duration = Duration::from_secs(1);
/// Longest wait for a key, so that a signal is noticed quickly.
const MAX_WAIT: Duration = Duration::from_millis(250);

/// The same, during a capture.
const CAPTURE_WAIT: Duration = Duration::from_millis(50);

const NOTICE_TIME: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Programs,
    Filters,
    Network,
    Diagnostic,
    Frames,
}

/// Each page, its title, and the key of its digit on a French keyboard, where
/// digits need Shift.
const PAGES: [(Page, Words, char); 6] = [
    (Page::Home, ("Accueil", "Home"), '&'),
    (Page::Programs, ("Programmes", "Programs"), 'é'),
    (Page::Filters, ("Filtres", "Filters"), '"'),
    (Page::Network, ("Réseau", "Network"), '\''),
    (Page::Diagnostic, ("Diagnostic", "Diagnosis"), '('),
    // Last: it is only there with its option.
    (Page::Frames, ("Trames", "Frames"), '-'),
];

struct App {
    page: usize,
    traffic: Traffic,
    /// Kernel index of the card in the frame.
    selected: Option<u32>,
    unit: Unit,
    filters: Filters,
    programs: programs::View,
    network: network::View,
    diagnostic: diagnostic::View,
    frames: frames::View,
    options: options::View,
    names: Names,
    /// To send to the service.
    request: Option<Request>,
    /// Why the last key did nothing.
    notice: Option<(Instant, &'static str)>,
    /// The first press of the key that erases the history.
    erasing: Option<Instant>,
    /// The list of keys is shown.
    help: bool,
    failure: Option<(Instant, String)>,
    complete: bool,
}

impl App {
    fn new() -> Self {
        Self {
            page: 0,
            traffic: Traffic::default(),
            selected: None,
            unit: Unit::default(),
            filters: Filters::default(),
            programs: programs::View::default(),
            network: network::View::default(),
            diagnostic: diagnostic::View::default(),
            frames: frames::View::default(),
            options: options::View::default(),
            names: Names::default(),
            request: None,
            notice: None,
            erasing: None,
            help: false,
            failure: None,
            complete: true,
        }
    }

    fn read_counters(&mut self) {
        match link::read() {
            Ok(links) => {
                self.traffic.update(links.list, Instant::now());
                self.complete = links.complete;
                self.failure = None;
                if self.position().is_none() {
                    self.selected = self.traffic.main_card();
                }
            }
            Err(error) => {
                let since = self.failure.take().map_or_else(Instant::now, |(since, _)| since);
                self.failure = Some((since, error.to_string()));
            }
        }
    }

    /// Starts what the page shown needs, and takes what is ready. Returns
    /// whether something changed.
    fn work(&mut self) -> bool {
        let page = PAGES[self.page].0;
        let public = self.options().public_address;
        // Each one must run.
        [
            self.network.work(page == Page::Network, public),
            self.diagnostic.work(page == Page::Diagnostic),
            self.frames.work(&self.names),
            self.programs.work(page == Page::Programs),
        ]
        .contains(&true)
    }

    fn options(&self) -> Options {
        self.filters.options().unwrap_or_default()
    }

    /// Those that the options show.
    fn pages(&self) -> &'static [(Page, Words, char)] {
        // While the service does not answer, a capture made before stays.
        let known = self.filters.options();
        let frames = known.map_or(self.page == PAGES.len() - 1, |options| options.capture);
        if frames { &PAGES } else { &PAGES[..PAGES.len() - 1] }
    }

    /// After an answer of the service.
    fn follow_options(&mut self) {
        if let Some(options) = self.filters.options() {
            self.programs.set_history(options.history);
        }
        // While the service does not answer, they are still right.
        if self.filters.options().is_some_and(|options| !options.names) {
            self.names = Names::default();
        }
        if self.filters.options().is_some_and(|options| !options.capture) {
            self.frames.close();
            if self.page >= self.pages().len() {
                self.page = 0;
            }
        }
    }

    fn card_name(&self) -> Option<&str> {
        self.position().map(|i| self.traffic.cards()[i].link.name.as_str())
    }

    fn position(&self) -> Option<usize> {
        self.traffic.cards().iter().position(|card| Some(card.link.index) == self.selected)
    }

    fn select(&mut self, down: bool) {
        let Some(position) = self.position() else { return };
        self.pick(if down { position + 1 } else { position.saturating_sub(1) });
    }

    fn pick(&mut self, wanted: usize) {
        if let Some(card) = self.traffic.cards().get(wanted) {
            self.selected = Some(card.link.index);
        }
    }

    fn show(&mut self, wanted: Page) {
        self.page = PAGES.iter().position(|page| page.0 == wanted).unwrap_or(0);
    }

    /// Returns false to quit.
    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.kind == KeyEventKind::Release {
            return true;
        }
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return false,
            // Any key closes the help, and does nothing else.
            _ if self.help => self.help = false,
            _ if self.options.shown => {
                self.request = self.options.handle(key.code, self.filters.options());
            }
            code if PAGES[self.page].0 == Page::Frames && {
                let card = self.card_name().map(str::to_owned);
                self.frames.handle(code, card.as_deref(), &self.options.settings)
            } => {}
            _ if PAGES[self.page].0 == Page::Filters && self.filters.takes(key.code) => {
                let cards = self.traffic.cards().iter().filter(|card| !card.link.loopback);
                let names: Vec<String> = cards.map(|card| card.link.name.clone()).collect();
                let shown = self.position().map(|i| self.traffic.cards()[i].link.name.as_str());
                self.request = self.filters.handle(key, &names, shown);
            }
            KeyCode::Char('q') => return false,
            KeyCode::Char('b') if PAGES[self.page].0 == Page::Programs => {
                match self.programs.block(self.card_name()) {
                    Ok(request) => {
                        self.request = Some(request);
                        // Where the trial is shown, to keep it or not.
                        self.show(Page::Filters);
                    }
                    Err(reason) => self.notice = Some((Instant::now(), reason)),
                }
            }
            // A program is chosen among those that use the network.
            KeyCode::Char('b') if PAGES[self.page].0 == Page::Filters => {
                self.show(Page::Programs);
                self.notice = Some((
                    Instant::now(),
                    tr("choisissez un programme, puis b", "choose a program, then b"),
                ));
            }
            KeyCode::Char('p') if PAGES[self.page].0 == Page::Programs => {
                self.programs.next_tab();
            }
            KeyCode::Char('e')
                if PAGES[self.page].0 == Page::Programs && self.programs.shows_history() =>
            {
                // Nothing brings it back: asked twice.
                if self.erasing.take().is_some_and(|since| since.elapsed() < NOTICE_TIME) {
                    self.request = Some(Request::ForgetHistory {});
                    self.notice = Some((Instant::now(), tr("historique effacé", "history erased")));
                } else {
                    self.erasing = Some(Instant::now());
                    let text = tr(
                        "encore e pour effacer tout l'historique, pour toujours",
                        "e again to erase the whole history, for ever",
                    );
                    self.notice = Some((Instant::now(), text));
                }
            }
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('o') => self.options.shown = true,
            KeyCode::Char('u') => self.unit = self.unit.other(),
            KeyCode::Right | KeyCode::Tab => self.page = (self.page + 1) % self.pages().len(),
            KeyCode::Left | KeyCode::BackTab => {
                let count = self.pages().len();
                self.page = (self.page + count - 1) % count;
            }
            KeyCode::Char('r') if PAGES[self.page].0 == Page::Diagnostic => self.diagnostic.again(),
            KeyCode::Up if PAGES[self.page].0 == Page::Network => self.network.scroll(false),
            KeyCode::Down if PAGES[self.page].0 == Page::Network => self.network.scroll(true),
            KeyCode::Up if PAGES[self.page].0 == Page::Home => self.select(false),
            KeyCode::Up if PAGES[self.page].0 == Page::Programs => self.programs.select(false),
            KeyCode::Down if PAGES[self.page].0 == Page::Programs => self.programs.select(true),
            KeyCode::Down if PAGES[self.page].0 == Page::Home => self.select(true),
            KeyCode::Char(typed) => {
                let digit = typed.to_digit(10).and_then(|n| usize::try_from(n).ok());
                let wanted = self
                    .pages()
                    .iter()
                    .enumerate()
                    .position(|(i, &(_, _, french))| digit == Some(i + 1) || typed == french);
                self.page = wanted.unwrap_or(self.page);
            }
            _ => {}
        }
        true
    }

    fn handle_mouse(&mut self, mouse: MouseEvent, clicks: &Clicks) {
        let arrow = match mouse.kind {
            MouseEventKind::ScrollUp => KeyCode::Up,
            MouseEventKind::ScrollDown => KeyCode::Down,
            MouseEventKind::Down(MouseButton::Left) => {
                let place = Position::new(mouse.column, mouse.row);
                let hit = clicks.iter().find(|(area, _)| area.contains(place));
                match hit.map(|(_, target)| *target) {
                    Some(Target::Page(page)) => self.page = page,
                    Some(Target::Period(period)) => self.programs.show_tab(period),
                    Some(Target::Program(row)) => {
                        self.programs.show_present();
                        self.programs.pick(row);
                        self.show(Page::Programs);
                    }
                    Some(Target::Row(row)) if self.options.shown => {
                        self.options.pick(row);
                        let space = KeyCode::Char(' ');
                        self.request = self.options.handle(space, self.filters.options());
                    }
                    Some(Target::Row(row)) => match PAGES[self.page].0 {
                        Page::Home => self.pick(row),
                        Page::Programs => self.programs.pick(row),
                        Page::Filters => self.filters.pick(row),
                        Page::Frames => self.frames.pick(row),
                        Page::Network | Page::Diagnostic => {}
                    },
                    None => {
                        (self.help, self.options.shown) = (false, false);
                        self.frames.close_guide();
                    }
                }
                return;
            }
            _ => return,
        };
        self.handle_key(KeyEvent::new(arrow, KeyModifiers::NONE));
    }

    /// Returns what can be clicked.
    fn draw(&self, frame: &mut Frame) -> Clicks {
        // The blank line under the tabs is the first to go in a small window.
        let gap = u16::from(frame.area().height > 24);
        let [header, _, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(gap),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        let mut clicks = Clicks::new();
        self.draw_header(frame, header, &mut clicks);
        match PAGES[self.page].0 {
            Page::Home => home::draw(
                frame,
                body,
                &home::View {
                    cards: self.traffic.cards(),
                    selected: self.position().unwrap_or(0),
                    unit: self.unit,
                    stale: self.failure.is_some(),
                    programs: &self.programs,
                },
                &mut clicks,
            ),
            Page::Programs => {
                self.programs.draw(frame, body, self.unit, &self.names, &mut clicks);
            }
            Page::Filters => self.filters.draw(frame, body, &mut clicks),
            Page::Network => self.network.draw(frame, body),
            Page::Diagnostic => self.diagnostic.draw(frame, body, self.filters.any_active()),
            Page::Frames => {
                self.frames.draw(frame, body, self.card_name(), &self.names, &mut clicks);
            }
        }
        frame.render_widget(self.footer(footer.width), footer);
        if self.options.shown {
            clicks.clear();
            self.options.draw(frame, body, self.filters.options(), &mut clicks);
        }
        if self.help {
            clicks.clear();
            draw_help(frame, body);
        }
        theme::paint(frame.buffer_mut(), self.options.settings.theme);
        clicks
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect, clicks: &mut Clicks) {
        // What must be seen from every page.
        let mark = |page: Page| match page {
            Page::Programs if self.programs.new_count() > 0 => " ▲",
            Page::Frames if self.frames.is_running() => " ●",
            _ => "",
        };
        let pages = self.pages();
        let width = usize::from(area.width);
        let marks: usize = pages.iter().map(|(page, ..)| mark(*page).chars().count()).sum();
        let titles: usize = pages.iter().map(|(_, title, _)| words(*title).chars().count()).sum();
        let summary = self.filters.summary();
        let brand = " NetScope  ";
        let mut spans = Vec::new();
        // The state of the filters is worth more than spaces and names.
        let full = titles + marks + 4 * pages.len();
        let tight = titles + marks + 3 * pages.len();
        let needed = summary.width() + 2;
        if width >= full + brand.len() + needed {
            spans.push(Span::styled(brand, ACCENT));
        }
        let end = if width >= full + needed { " " } else { "" };
        let names = width >= tight + needed || width >= tight && needed == 2;
        for (i, (page, title, _)) in pages.iter().enumerate() {
            let number = i + 1;
            let text = if names || i == self.page {
                format!(" {number} {}{}{end}", words(*title), mark(*page))
            } else {
                format!(" {number}{end}")
            };
            let tab = Span::styled(text, if i == self.page { ACTIVE } else { DIM });
            let before: usize = spans.iter().map(Span::width).sum();
            let [before, width] =
                [before, tab.width()].map(|n| u16::try_from(n).unwrap_or(u16::MAX));
            let place = Rect { x: area.x.saturating_add(before), width, ..area };
            clicks.push((place.intersection(area), Target::Page(i)));
            spans.push(tab);
        }
        let used: usize = spans.iter().map(Span::width).sum();
        if used + summary.width() + 2 <= area.width.into() {
            spans.push(Span::raw(" ".repeat(usize::from(area.width) - used - summary.width() - 1)));
            spans.push(summary);
        }
        frame.render_widget(Line::from(spans), area);
    }

    /// The keys, unless there is a problem to tell.
    fn footer(&self, width: u16) -> Line<'static> {
        if let Some((since, reason)) = &self.failure {
            let seconds = since.elapsed().as_secs();
            let text = tr!(
                " ▲ Données figées depuis {seconds} s : {reason}",
                " ▲ Data frozen for {seconds} s: {reason}"
            );
            return Line::styled(text, WARNING);
        }
        if !self.complete {
            return Line::styled(
                tr(
                    " ▲ Liste incomplète : une carte peut manquer",
                    " ▲ Incomplete list: a card may be missing",
                ),
                WARNING,
            );
        }
        if let Some((since, text)) = self.notice
            && since.elapsed() < NOTICE_TIME
        {
            return Line::styled(format!(" ▲ {text}"), WARNING);
        }
        let mut shown = match PAGES[self.page].0 {
            Page::Home => vec![("↑↓", tr("carte", "card"))],
            Page::Programs => {
                let mut keys = vec![
                    ("↑↓", tr("choisir", "choose")),
                    ("p", tr("vue", "view")),
                    ("b", tr("bloquer", "block")),
                ];
                if self.programs.shows_history() {
                    keys.push(("e", tr("effacer", "erase")));
                }
                keys
            }
            Page::Filters => self.filters.keys(),
            Page::Network => vec![("↑↓", tr("défiler", "scroll"))],
            Page::Diagnostic => vec![("r", tr("refaire l'essai", "test again"))],
            Page::Frames => self.frames.keys(),
        };
        let typing = match PAGES[self.page].0 {
            Page::Filters => self.filters.is_editing(),
            Page::Frames => self.frames.is_typing(),
            _ => false,
        };
        if !typing {
            shown.extend([
                ("←→", "page"),
                ("o", tr("paramètres", "settings")),
                ("?", tr("aide", "help")),
                ("q", tr("quitter", "quit")),
            ]);
        }
        // The help has them all.
        for less in ["←→", tr("Fin", "End"), "o", "h"] {
            if keys(&shown).width() > width.into() {
                shown.retain(|(key, _)| *key != less);
            }
        }
        keys(&shown)
    }
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let help = [
        (tr("1 à 6, ←→", "1 to 6, ←→"), tr("changer de page", "change page")),
        (
            "o",
            tr(
                "paramètres : options, langue, thème, dossier",
                "settings: options, language, theme, frames folder",
            ),
        ),
        ("↑↓", tr("choisir une ligne, ou défiler", "choose a row, or scroll")),
        ("u", tr("débits en octets ou en bits", "rates in bytes or in bits")),
        ("b", tr("bloquer un programme, ou un port ouvert", "block a program, or an open port")),
        (
            "p",
            tr(
                "programmes : maintenant, ports ouverts, historique",
                "programs: now, open ports, history",
            ),
        ),
        ("e", tr("effacer l'historique des programmes", "erase the history of programs")),
        ("n", tr("nouveau filtre sur une adresse, un port…", "new filter on an address, a port…")),
        (tr("Entrée", "Enter"), tr("garder un filtre à l'essai", "keep a filter on trial")),
        (tr("espace", "space"), tr("activer ou désactiver le filtre", "turn the filter on or off")),
        (tr("Suppr", "Del"), tr("supprimer le filtre", "delete the filter")),
        ("x", tr("désactiver tous les filtres", "turn all filters off")),
        ("r", tr("refaire le diagnostic", "run the diagnosis again")),
        (
            "/  h  s",
            tr(
                "trames : filtrer, aide des filtres, enregistrer",
                "frames: filter, help of filters, save",
            ),
        ),
        (
            tr("souris", "mouse"),
            tr("cliquer sur un onglet ou une ligne", "click on a tab or a row"),
        ),
        (
            tr("Maj+souris", "Shift+mouse"),
            tr("sélectionner du texte à copier", "select text to copy"),
        ),
        ("q", tr("quitter", "quit")),
    ];
    let mut text: Vec<Line> = help
        .into_iter()
        .map(|(key, action)| {
            Line::from(vec![Span::styled(format!("{key:<12}"), ACCENT), Span::raw(action)])
        })
        .collect();
    text.push(Line::default());
    text.push(Line::styled(
        tr(
            "Un nouveau filtre s'annule après 15 s si on ne le garde pas.",
            "A new filter is cancelled after 15 s unless it is kept.",
        ),
        DIM,
    ));
    text.push(Line::styled(
        tr(
            "Secours, dans un autre terminal : netscope secours",
            "Rescue, in another terminal: netscope secours",
        ),
        DIM,
    ));
    let width = area.width.min(66);
    let height = wrapped_height(&text, width).min(area.height);
    let place = area.centered(Constraint::Length(width), Constraint::Length(height));
    frame.render_widget(Clear, place);
    text_panel(frame, place, tr("Aide", "Help"), text);
}

/// Gives the terminal back, however the screen ends. After a panic, the hook
/// installed by ratatui has already done it: a second time would put the cursor
/// back over the message.
struct Restore;

/// The terminal may be gone: then there is nobody to tell.
fn restore() {
    _ = execute!(io::stdout(), DisableMouseCapture);
    _ = ratatui::try_restore();
}

impl Drop for Restore {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            restore();
        }
    }
}

/// Ends the program if a signal did not. When its terminal goes away,
/// crossterm 0.29 reads it for ever and never gives control back.
fn end_anyway(stop: Arc<AtomicBool>) -> io::Result<()> {
    const PATIENCE: Duration = Duration::from_secs(1);
    let watch = move || {
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(MAX_WAIT);
        }
        std::thread::sleep(PATIENCE);
        restore();
        std::process::exit(1);
    };
    std::thread::Builder::new().name("signals".into()).spawn(watch).map(|_| ())
}

pub fn run() -> io::Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(io::Error::other(tr(
            "l'écran interactif demande un terminal",
            "the interactive screen needs a terminal",
        )));
    }
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGTERM, SIGHUP, SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    end_anyway(Arc::clone(&stop))?;
    // Before try_init(), which can fail halfway.
    let _restore = Restore;
    let mut terminal = ratatui::try_init()?;
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        _ = execute!(io::stdout(), DisableMouseCapture);
        hook(panic);
    }));
    execute!(io::stdout(), EnableMouseCapture)?;
    let service = Worker::start()?;
    let mut app = App::new();
    app.options.settings = Settings::read();
    let mut next = Instant::now();
    let mut changed = true;
    let mut clicks = Clicks::new();

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= next {
            app.read_counters();
            changed = true;
            // Steady pace; after a long pause, start again from now.
            next = if now - next < PERIOD / 2 { next + PERIOD } else { now + PERIOD };
        }
        while let Ok(answer) = service.answers.try_recv() {
            match answer {
                Answer::Filter { asked, result } => {
                    app.filters.receive(asked, result);
                    app.follow_options();
                }
                Answer::Programs(result, cards) => app.programs.receive(result, cards),
                Answer::Names(names) => {
                    app.names.update(names.revision, names.list.unwrap_or_default());
                }
                Answer::History(result) => app.programs.receive_history(result),
            }
            changed = true;
        }
        changed |= app.work();
        if changed {
            terminal.draw(|frame| clicks = app.draw(frame))?;
            changed = false;
        }
        // Frames wait in the kernel, which drops them once it is full.
        let longest = if app.frames.is_running() { CAPTURE_WAIT } else { MAX_WAIT };
        let wait = next.saturating_duration_since(Instant::now()).min(longest);
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) if !app.handle_key(key) => break,
                // Reported each time the mouse moves.
                Event::Mouse(mouse) if matches!(mouse.kind, MouseEventKind::Moved) => {}
                Event::Mouse(mouse) => {
                    app.handle_mouse(mouse, &clicks);
                    changed = true;
                }
                _ => changed = true,
            }
            if let Some(request) = app.request.take() {
                service.requests.send(request).map_err(io::Error::other)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::Language;
    use crate::link::{self, Link};
    use netscope_proto::State;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn app(cards: u32) -> App {
        let mut app = App::new();
        let start = Instant::now();
        for second in 0..70u64 {
            let links = (1..=cards).map(|index| Link {
                index,
                name: format!("carte{index}"),
                state: link::State::Connected,
                loopback: false,
                received: second * second * 50_000,
                sent: second * 300,
            });
            app.traffic.update(links.collect(), start + PERIOD * u32::try_from(second).unwrap());
        }
        app.selected = app.traffic.main_card();
        app
    }

    fn screen(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| _ = app.draw(frame)).unwrap();
        terminal.backend().to_string()
    }

    /// Every page at every size, one thread per page: there are many screens.
    #[test]
    fn every_window_size_can_be_drawn() {
        std::thread::scope(|scope| {
            // The last one is the ports, inside the programs.
            let pages = (0..=PAGES.len()).flat_map(|page| Language::ALL.map(|to| (page, to)));
            for (page, language) in pages {
                scope.spawn(move || {
                    crate::lang::set(language);
                    for cards in [0, 1, 40] {
                        let mut app = app(cards);
                        app.page = if page == PAGES.len() { 1 } else { page };
                        app.filters = match cards {
                            0 => Filters::default(),
                            1 => filters::tests::with(3, State::Trial { milliseconds_left: 7_000 }),
                            _ => filters::tests::with(32, State::Confirmed),
                        };
                        app.programs = programs::tests::with(cards);
                        if page == PAGES.len() {
                            app.programs.next_tab();
                        }
                        app.network = network::tests::with(cards);
                        app.diagnostic = diagnostic::tests::with(cards);
                        app.frames = frames::tests::with(cards);
                        app.options.shown = cards == 40 && page == 0;
                        app.unit = if cards == 1 { Unit::Bits } else { Unit::Bytes };
                        if cards == 0 && page == 2 {
                            app.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
                            assert!(app.filters.is_editing());
                        }
                        for (width, height) in
                            (1..150).step_by(3).flat_map(|w| (1..45).map(move |h| (w, h)))
                        {
                            screen(&app, width, height);
                        }
                    }
                });
            }
        });
    }

    /// French letters, or words left in the panels, betray a forgotten text.
    #[test]
    fn nothing_stays_in_french_in_an_english_screen() {
        crate::lang::set(Language::English);
        for page in 0..PAGES.len() {
            for (help, shown) in [(false, false), (true, false), (false, true)] {
                for count in [0, 1, 2] {
                    let mut app = app(count);
                    app.page = page;
                    app.filters = filters::tests::with(count.into(), State::Confirmed);
                    app.programs = programs::tests::with(count);
                    app.network = network::tests::with(count);
                    app.diagnostic = diagnostic::tests::with(count);
                    app.frames = frames::tests::with(count);
                    (app.help, app.options.shown) = (help, shown);
                    let text = screen(&app, 130, 45);
                    let french = |c: char| "éèêàçùôî".contains(c);
                    let words = ["aucun", "octets", "programme ", "carte ", " une ", " les "];
                    let found = words.iter().find(|word| text.to_lowercase().contains(**word));
                    assert!(!text.contains(french) && found.is_none(), "{found:?}\n{text}");
                }
            }
        }
        crate::lang::set(Language::French);
    }

    #[test]
    fn the_selected_card_stays_visible_and_the_others_are_counted() {
        let mut app = app(40);
        app.selected = Some(30);
        for (width, height) in [(80, 24), (80, 6), (30, 12)] {
            let text = screen(&app, width, height);
            assert!(text.contains("▌ ● carte30"), "{width}x{height}\n{text}");
            assert!(text.contains("autres cartes"), "{width}x{height}\n{text}");
        }
    }

    #[test]
    fn b_leads_to_the_programs_and_then_blocks_one() {
        let press = |app: &mut App| {
            app.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
        };
        let mut app = app(1);
        app.programs = programs::tests::with(1);
        app.page = 2;
        press(&mut app);
        assert!(PAGES[app.page].0 == Page::Programs && app.request.is_none());
        assert!(screen(&app, 80, 24).contains("choisissez un programme"));
        press(&mut app);
        assert!(PAGES[app.page].0 == Page::Filters);
        assert!(matches!(app.request, Some(Request::Add { .. })));

        // Without any program, the key says why it does nothing.
        app.programs = programs::View::default();
        app.page = 1;
        app.request = None;
        press(&mut app);
        assert!(app.request.is_none() && screen(&app, 80, 24).contains("aucun programme"));
    }

    #[test]
    fn a_trial_and_its_keys_are_shown() {
        let mut app = app(1);
        app.page = 2;
        app.filters = filters::tests::with(3, State::Trial { milliseconds_left: 6_001 });
        let text = screen(&app, 80, 24);
        for expected in ["de /usr/bin/prog\\x1b3", "annulé dans 7 s", "Entrée garder", "n nouveau"]
        {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
    }

    #[test]
    fn old_data_is_not_shown_as_current() {
        let mut app = app(1);
        assert!(!screen(&app, 80, 24).contains("—"));
        app.failure = Some((Instant::now(), "raison".into()));
        let text = screen(&app, 80, 24);
        assert!(text.contains("Données figées") && text.contains("Réception  —"), "{text}");
    }

    #[test]
    fn the_history_is_shown_and_erased_only_when_asked_twice() {
        let press = |app: &mut App, key| {
            app.handle_key(KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE));
        };
        let mut app = app(1);
        app.programs = programs::tests::with(3);
        app.page = 1;
        press(&mut app, 'e');
        press(&mut app, 'e');
        assert!(app.request.is_none());
        for _ in 0..4 {
            press(&mut app, 'p');
            for (width, height) in (1..150).step_by(3).flat_map(|w| (1..45).map(move |h| (w, h))) {
                screen(&app, width, height);
            }
        }
        let text = screen(&app, 80, 24);
        assert!(text.contains("(prog00)  nouveau") && text.contains("Enregistré"), "{text}");
        press(&mut app, 'e');
        assert!(app.request.is_none());
        press(&mut app, 'e');
        assert!(matches!(app.request, Some(Request::ForgetHistory {})));
    }

    #[test]
    fn the_way_to_the_internet_is_shown_at_every_width() {
        let mut app = app(1);
        app.page = 3;
        app.network = network::tests::with(2);
        for width in [60, 80, 103, 104, 160] {
            let text = screen(&app, width, 40);
            for expected in ["Vers Internet", "Passerelle", "Cartes", "Routes"] {
                assert!(text.contains(expected), "{width} {expected}\n{text}");
            }
        }
    }

    #[test]
    fn the_frames_are_there_only_with_their_option() {
        let mut app = app(1);
        let press = |app: &mut App, key| {
            app.handle_key(KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE));
        };
        for (on, page) in [(false, 0), (true, 5)] {
            let options = Options { capture: on, ..Options::default() };
            app.filters = filters::tests::with(1, State::Confirmed).with_options(options);
            app.follow_options();
            press(&mut app, '6');
            assert_eq!(app.page, page);
            let text = screen(&app, 100, 24);
            assert_eq!(text.contains("6 Trames"), on, "{text}");
            assert!(text.contains("1 filtre "), "{text}");
        }
        // Turned off while it is shown.
        app.filters = filters::tests::with(1, State::Confirmed);
        app.follow_options();
        assert_eq!(app.page, 0);
    }

    #[test]
    fn every_theme_has_all_the_colours() {
        for page in 0..PAGES.len() {
            for help in [false, true] {
                let mut app = app(2);
                app.page = page;
                app.programs = programs::tests::with(2);
                app.network = network::tests::with(2);
                app.diagnostic = diagnostic::tests::with(2);
                app.frames = frames::tests::with(2);
                (app.help, app.options.shown) = (help, !help);
                let mut terminal = Terminal::new(TestBackend::new(130, 60)).unwrap();
                terminal.draw(|frame| _ = app.draw(frame)).unwrap();
                assert!(theme::tests::is_known(terminal.backend().buffer()), "page {page}");
            }
        }
    }
}
