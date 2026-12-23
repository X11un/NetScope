//! The interactive screen.

mod diagnostic;
mod filters;
mod form;
mod network;
mod programs;
mod rates;
mod theme;

use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::text::{Line, Span};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::link;
use crate::service::{Answer, Worker};
use crate::text::Unit;
use crate::traffic::Traffic;
use filters::Filters;
use netscope_proto::Request;
use theme::{ACTIVE_TAB, DIM, STRONG, WARNING};

const PERIOD: Duration = Duration::from_secs(1);
/// Longest wait for a key, so that a signal is noticed quickly.
const MAX_WAIT: Duration = Duration::from_millis(250);

const NOTICE_TIME: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Rates,
    Programs,
    Filters,
    Network,
    Diagnostic,
}

/// Each page, its title, and the key of its digit on a French keyboard, where
/// digits need Shift.
const PAGES: [(Page, &str, char); 5] = [
    (Page::Rates, "Débit", '&'),
    (Page::Programs, "Programmes", 'é'),
    (Page::Filters, "Filtres", '"'),
    (Page::Network, "Réseau", '\''),
    (Page::Diagnostic, "Diagnostic", '('),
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
    /// To send to the service.
    request: Option<Request>,
    /// Why the last key did nothing.
    notice: Option<(Instant, &'static str)>,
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
            request: None,
            notice: None,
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
        let network = self.network.work(page == Page::Network);
        self.diagnostic.work(page == Page::Diagnostic) || network
    }

    fn position(&self) -> Option<usize> {
        self.traffic.cards().iter().position(|card| Some(card.link.index) == self.selected)
    }

    fn select(&mut self, down: bool) {
        let Some(position) = self.position() else { return };
        let wanted = if down { position + 1 } else { position.saturating_sub(1) };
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
            _ if PAGES[self.page].0 == Page::Filters && self.filters.takes(key.code) => {
                let cards = self.traffic.cards().iter().filter(|card| !card.link.loopback);
                let names: Vec<String> = cards.map(|card| card.link.name.clone()).collect();
                let shown = self.position().map(|i| self.traffic.cards()[i].link.name.as_str());
                self.request = self.filters.handle(key, &names, shown);
            }
            KeyCode::Char('q') => return false,
            KeyCode::Char('b') if PAGES[self.page].0 == Page::Programs => {
                match self.programs.block() {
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
                self.notice = Some((Instant::now(), "choisissez un programme, puis b"));
            }
            KeyCode::Char('u') => self.unit = self.unit.other(),
            KeyCode::Right | KeyCode::Tab => self.page = (self.page + 1) % PAGES.len(),
            KeyCode::Left | KeyCode::BackTab => {
                self.page = (self.page + PAGES.len() - 1) % PAGES.len();
            }
            KeyCode::Char('r') if PAGES[self.page].0 == Page::Diagnostic => self.diagnostic.again(),
            KeyCode::Up if PAGES[self.page].0 == Page::Network => self.network.scroll(false),
            KeyCode::Down if PAGES[self.page].0 == Page::Network => self.network.scroll(true),
            KeyCode::Up if PAGES[self.page].0 == Page::Rates => self.select(false),
            KeyCode::Up if PAGES[self.page].0 == Page::Programs => self.programs.select(false),
            KeyCode::Down if PAGES[self.page].0 == Page::Programs => self.programs.select(true),
            KeyCode::Down if PAGES[self.page].0 == Page::Rates => self.select(true),
            KeyCode::Char(typed) => {
                let digit = typed.to_digit(10).and_then(|n| usize::try_from(n).ok());
                let wanted = PAGES
                    .iter()
                    .enumerate()
                    .position(|(i, &(_, _, french))| digit == Some(i + 1) || typed == french);
                self.page = wanted.unwrap_or(self.page);
            }
            _ => {}
        }
        true
    }

    fn draw(&self, frame: &mut Frame) {
        // The blank line under the tabs is the first to go in a small window.
        let gap = u16::from(frame.area().height > 24);
        let [tabs, _, body, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(gap),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        frame.render_widget(self.tabs(tabs.width), tabs);
        match PAGES[self.page].0 {
            Page::Rates => rates::draw(
                frame,
                body,
                &rates::View {
                    cards: self.traffic.cards(),
                    selected: self.position().unwrap_or(0),
                    unit: self.unit,
                    stale: self.failure.is_some(),
                },
            ),
            Page::Programs => self.programs.draw(frame, body, self.unit),
            Page::Filters => self.filters.draw(frame, body),
            Page::Network => self.network.draw(frame, body),
            Page::Diagnostic => self.diagnostic.draw(frame, body, self.filters.any_active()),
        }
        frame.render_widget(self.footer(), footer);
    }

    fn tabs(&self, width: u16) -> Line<'static> {
        let full: usize = PAGES.iter().map(|(_, title, _)| title.chars().count() + 4).sum();
        let brand = " NetScope  ";
        let mut left = usize::from(width);
        let mut spans = Vec::new();
        if left >= full + brand.len() {
            spans.push(Span::styled(brand, STRONG));
            left -= brand.len();
        }
        for (i, (_, title, _)) in PAGES.iter().enumerate() {
            let number = i + 1;
            spans.push(if i == self.page {
                Span::styled(format!(" {number} {title} "), ACTIVE_TAB)
            } else if left >= full {
                Span::styled(format!(" {number} {title} "), DIM)
            } else {
                Span::styled(format!(" {number} "), DIM)
            });
        }
        Line::from(spans)
    }

    /// The keys, unless there is a problem to tell.
    fn footer(&self) -> Line<'static> {
        if let Some((since, reason)) = &self.failure {
            let seconds = since.elapsed().as_secs();
            return Line::styled(
                format!(" ▲ Données figées depuis {seconds} s : {reason}"),
                WARNING,
            );
        }
        if !self.complete {
            return Line::styled(" ▲ Liste incomplète : une carte peut manquer", WARNING);
        }
        if let Some((since, text)) = self.notice
            && since.elapsed() < NOTICE_TIME
        {
            return Line::styled(format!(" ▲ {text}"), WARNING);
        }
        let mut keys = vec![("←→", "page"), ("q", "quitter")];
        let what = match PAGES[self.page].0 {
            Page::Rates => Some("carte"),
            Page::Programs => Some("programme"),
            _ => None,
        };
        if let Some(what) = what {
            let other = match self.unit {
                Unit::Bytes => "en bits",
                Unit::Bits => "en octets",
            };
            keys.splice(0..0, [("↑↓", what), ("u", other)]);
        }
        match PAGES[self.page].0 {
            Page::Network => keys.insert(0, ("↑↓", "défiler")),
            Page::Diagnostic => keys.insert(0, ("r", "refaire l'essai")),
            _ => {}
        }
        if PAGES[self.page].0 == Page::Programs {
            keys.insert(0, ("b", "bloquer"));
        }
        if PAGES[self.page].0 == Page::Filters {
            if self.filters.is_editing() {
                keys.clear();
            }
            keys.splice(0..0, self.filters.keys());
        }
        Line::from_iter(keys.into_iter().flat_map(|(key, action)| {
            [Span::styled(format!(" {key} "), STRONG), Span::styled(format!("{action}  "), DIM)]
        }))
    }
}

/// Gives the terminal back, however the screen ends. After a panic, the hook
/// installed by ratatui has already done it: a second time would put the cursor
/// back over the message.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            // The terminal may be gone: then there is nobody to tell.
            _ = ratatui::try_restore();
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
        _ = ratatui::try_restore();
        std::process::exit(1);
    };
    std::thread::Builder::new().name("signals".into()).spawn(watch).map(|_| ())
}

pub fn run() -> io::Result<()> {
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err(io::Error::other("l'écran interactif demande un terminal"));
    }
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGTERM, SIGHUP, SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    end_anyway(Arc::clone(&stop))?;
    // Before try_init(), which can fail halfway.
    let _restore = Restore;
    let mut terminal = ratatui::try_init()?;
    let service = Worker::start()?;
    let mut app = App::new();
    let mut next = Instant::now();
    let mut changed = true;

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
                Answer::Filter { asked, result } => app.filters.receive(asked, result),
                Answer::Programs(result, cards) => app.programs.receive(result, cards),
            }
            changed = true;
        }
        changed |= app.work();
        if changed {
            terminal.draw(|frame| app.draw(frame))?;
            changed = false;
        }
        let wait = next.saturating_duration_since(Instant::now()).min(MAX_WAIT);
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) if !app.handle_key(key) => break,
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
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal.backend().to_string()
    }

    /// Every page at every size, one thread per page: there are many screens.
    #[test]
    fn every_window_size_can_be_drawn() {
        std::thread::scope(|scope| {
            for page in 0..PAGES.len() {
                scope.spawn(move || {
                    for cards in [0, 1, 40] {
                        let mut app = app(cards);
                        app.page = page;
                        app.filters = match cards {
                            0 => Filters::default(),
                            1 => filters::tests::with(3, State::Trial { milliseconds_left: 7_000 }),
                            _ => filters::tests::with(32, State::Confirmed),
                        };
                        app.programs = programs::tests::with(cards);
                        app.network = network::tests::with(cards);
                        app.diagnostic = diagnostic::tests::with(cards);
                        app.unit = if cards == 1 { Unit::Bits } else { Unit::Bytes };
                        if cards == 0 && page == 2 {
                            app.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
                            assert!(app.filters.is_editing());
                        }
                        for (width, height) in (1..100).flat_map(|w| (1..35).map(move |h| (w, h))) {
                            screen(&app, width, height);
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn the_selected_card_stays_visible_and_the_others_are_counted() {
        let mut app = app(40);
        app.selected = Some(30);
        for (width, height) in [(80, 24), (80, 6), (30, 12)] {
            let text = screen(&app, width, height);
            assert!(text.contains("▸ ● carte30"), "{width}x{height}\n{text}");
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
        assert!(text.contains("Données figées") && text.contains("Réception         —"), "{text}");
    }
}
