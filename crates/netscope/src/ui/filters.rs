//! Page "Filtres": the list of the filters, the selected one, and the form.

use std::time::{Duration, Instant};

use netscope_proto::{Filter, Request, Rule, State, Status, TRIAL_SECONDS};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Margin, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::form::{Form, Outcome};
use super::theme::{DIM, FRAME_WIDTH, GOOD, RECEIVED, SENT, STRONG, WARNING, frame, window};
use crate::service::{Failure, describe, describe_count, describe_mode, describe_rule, label};
use crate::text::shorten;

const REFUSAL_TIME: Duration = Duration::from_secs(5);
/// Lines of the frame of the selected filter.
const DETAIL_LINES: u16 = 8;

#[derive(Default)]
pub struct Filters {
    /// None until the first answer.
    last: Option<Result<Status, Failure>>,
    /// Why the last key did nothing.
    refusal: Option<(Instant, Failure)>,
    selected: Option<u64>,
    /// The highest number seen, to notice a new filter.
    newest: u64,
    form: Option<Form>,
}

impl Filters {
    /// `asked` is true for the answer to a key.
    pub fn receive(&mut self, asked: bool, result: Result<Status, Failure>) {
        if asked {
            self.refusal = None;
            match (&result, &mut self.form) {
                (Ok(_), _) => self.form = None,
                (Err(failure), Some(form)) => form.error = Some(failure.to_string()),
                (Err(failure), None) => self.refusal = Some((Instant::now(), failure.clone())),
            }
            // Refused, but the filters are still what they were.
            if matches!(result, Err(Failure::Refused(_))) {
                return;
            }
        }
        if let Ok(status) = &result
            && let Some(newest) = status.filters.iter().map(|filter| filter.id).max()
            && newest > self.newest
        {
            self.newest = newest;
            self.selected = Some(newest);
        }
        self.last = Some(result);
    }

    fn list(&self) -> &[Filter] {
        match &self.last {
            Some(Ok(status)) => &status.filters,
            _ => &[],
        }
    }

    fn position(&self) -> usize {
        self.list().iter().position(|filter| Some(filter.id) == self.selected).unwrap_or(0)
    }

    /// Whether this key is for this page. The form takes them all.
    pub fn takes(&self, code: KeyCode) -> bool {
        self.is_editing()
            || matches!(
                code,
                KeyCode::Up
                    | KeyCode::Down
                    | KeyCode::Enter
                    | KeyCode::Delete
                    | KeyCode::Backspace
                    | KeyCode::Char('n' | 'x' | ' ')
            )
    }

    pub fn is_editing(&self) -> bool {
        self.form.is_some()
    }

    /// What a key asks to the service. `cards` and `card` are for the form.
    pub fn handle(
        &mut self,
        key: KeyEvent,
        cards: &[String],
        card: Option<&str>,
    ) -> Option<Request> {
        if let Some(form) = &mut self.form {
            match form.handle(key) {
                Outcome::Editing => {}
                Outcome::Cancelled => self.form = None,
                // It stays until the service agrees.
                Outcome::Submitted(rule) => return Some(Request::Add { rule }),
            }
            return None;
        }
        let position = self.position();
        let selected = self.list().get(position);
        match key.code {
            KeyCode::Char('n') => self.form = Some(Form::new(cards.to_vec(), card)),
            KeyCode::Char('x') => return Some(Request::DisableAll {}),
            KeyCode::Up | KeyCode::Down => {
                let wanted = if key.code == KeyCode::Down {
                    position + 1
                } else {
                    position.saturating_sub(1)
                };
                if let Some(id) = self.list().get(wanted).map(|filter| filter.id) {
                    self.selected = Some(id);
                }
            }
            KeyCode::Enter => {
                let filter = selected?;
                return matches!(filter.state, State::Trial { .. })
                    .then_some(Request::Confirm { id: filter.id });
            }
            KeyCode::Char(' ') => {
                let filter = selected?;
                return Some(match filter.state {
                    State::Off(_) => Request::Enable { id: filter.id },
                    _ => Request::Disable { id: filter.id },
                });
            }
            KeyCode::Delete | KeyCode::Backspace => {
                return Some(Request::Delete { id: selected?.id });
            }
            _ => {}
        }
        None
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        if self.form.is_some() {
            return vec![
                ("↑↓", "champ"),
                ("←→", "choix"),
                ("Entrée", "essayer 15 s"),
                ("Échap", "annuler"),
            ];
        }
        let mut keys = vec![("n", "nouveau")];
        if !self.list().is_empty() {
            keys.insert(0, ("↑↓", "filtre"));
            keys.push(("x", "tout désactiver"));
        }
        keys
    }

    pub fn draw(&self, target: &mut Frame, area: Rect) {
        let area =
            Rect { x: area.x + 1, width: area.width.saturating_sub(2).min(FRAME_WIDTH), ..area }
                .intersection(area);
        if let Some(form) = &self.form {
            draw_lines(target, area, "Nouveau filtre", form.lines());
            return;
        }
        let list = self.list();
        let mut message = match &self.last {
            None => vec![Line::styled("Lecture…", DIM)],
            Some(Err(failure)) => vec![
                Line::styled(format!("▲ {failure}."), WARNING),
                Line::styled("Les filtres demandent ce service, lancé par root.", DIM),
            ],
            Some(Ok(_)) if list.is_empty() => vec![
                Line::from("Aucun filtre."),
                Line::styled("n : bloquer une adresse, un port ou un protocole.", DIM),
                Line::styled("Pour un programme : page Programmes, touche b.", DIM),
            ],
            Some(Ok(_)) => vec![],
        };
        if let Some((since, failure)) = &self.refusal
            && since.elapsed() < REFUSAL_TIME
        {
            message.push(Line::styled(format!("▲ {failure}."), WARNING));
        }
        if list.is_empty() {
            draw_lines(target, area, "Filtres", message);
            return;
        }

        let selected = self.position();
        // The list keeps at least one line; in a small window the details go.
        let wanted = u16::try_from(list.len()).unwrap_or(u16::MAX).saturating_add(2);
        let details = if area.height >= DETAIL_LINES + 3 { DETAIL_LINES } else { 0 };
        let height = wanted.min(area.height - details);
        let top = Rect { height, ..area };
        let inside = top.inner(Margin::new(2, 1));
        let (shown, hidden) = window(list.len(), selected, inside.height.into());
        let mut lines: Vec<Line> =
            shown.map(|i| list_line(&list[i], i == selected, inside.width.into())).collect();
        if hidden > 0 {
            let plural = if hidden > 1 { "s" } else { "" };
            lines.push(Line::styled(format!("  … {hidden} autre{plural} filtre{plural}"), DIM));
        }
        target.render_widget(frame(vec![Span::styled("Filtres", STRONG)]), top);
        target.render_widget(Paragraph::new(lines), inside);

        let rest = Rect { y: area.y + height, height: area.height - height, ..area };
        if let Some(filter) = list.get(selected)
            && details > 0
        {
            let mut lines = describe_filter(filter);
            lines.extend(message);
            draw_lines(target, rest, "Détail", lines);
        }
    }
}

/// A frame as high as its text.
fn draw_lines(target: &mut Frame, area: Rect, title: &'static str, lines: Vec<Line<'static>>) {
    let width = usize::from(area.width.saturating_sub(4)).max(1);
    let count: usize = lines.iter().map(|line| line.width().div_ceil(width).max(1)).sum();
    let height = u16::try_from(count).unwrap_or(u16::MAX).saturating_add(2);
    let place = Rect { height, ..area }.intersection(area);
    target.render_widget(frame(vec![Span::styled(title, STRONG)]), place);
    target.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        place.inner(Margin::new(2, 1)),
    );
}

fn state_style(state: State) -> Style {
    match state {
        State::Trial { .. } => WARNING,
        State::Confirmed => GOOD,
        State::Off(_) => DIM,
    }
}

fn list_line(filter: &Filter, selected: bool, width: usize) -> Line<'static> {
    let style = state_style(filter.state);
    let state = match filter.state {
        State::Trial { milliseconds_left } => {
            format!("essai {:>2} s", milliseconds_left.div_ceil(1000))
        }
        State::Confirmed => "actif".into(),
        State::Off(_) => "désactivé".into(),
    };
    let blocked = filter.blocked.map_or_else(|| "?".into(), |count| count.to_string());
    let blocked = match filter.state {
        State::Off(_) => String::new(),
        _ => format!("{blocked} bloqués"),
    };
    let right = format!("  {state:<10}{blocked:>14}");
    let (arrow, arrow_style) = match &filter.rule {
        Rule::Traffic { direction: netscope_proto::Direction::In, .. } => ("↓ ", RECEIVED.text),
        Rule::Traffic { .. } => ("↑ ", SENT.text),
        Rule::Program { .. } => ("◆ ", STRONG),
    };
    let room = width.saturating_sub(6 + right.chars().count());
    let text = shorten(&label(&filter.rule), room);
    Line::from(vec![
        Span::styled(if selected { "▸ " } else { "  " }, STRONG),
        Span::styled("● ", style),
        Span::styled(arrow, if let State::Off(_) = filter.state { DIM } else { arrow_style }),
        Span::styled(format!("{text:<room$}"), if selected { STRONG } else { Style::new() }),
        Span::styled(right, style),
    ])
}

fn describe_filter(filter: &Filter) -> Vec<Line<'static>> {
    let style = state_style(filter.state);
    let mut lines =
        vec![Line::from(vec![Span::raw("Bloquer "), Span::raw(describe_rule(&filter.rule))])];
    let mut state = vec![Span::styled(describe(filter.state), style)];
    if let State::Trial { milliseconds_left } = filter.state {
        // One mark for each second: full ones are left.
        let left = milliseconds_left.div_ceil(1000).min(TRIAL_SECONDS);
        let [full, empty] = [left, TRIAL_SECONDS - left]
            .map(|count| "━".repeat(usize::try_from(count).unwrap_or(0)));
        state.push(Span::styled(format!("  {full}"), WARNING));
        state.push(Span::styled(empty, DIM));
    }
    lines.push(Line::from(state));
    let mut facts = describe_count(filter);
    if let Some(mode) = filter.mode {
        facts = format!("{facts}, {}", describe_mode(mode));
    }
    lines.push(Line::styled(facts, DIM));
    if let Rule::Program { .. } = filter.rule {
        lines.push(Line::styled("Vaut pour ce fichier : pas pour une copie placée ailleurs.", DIM));
    }
    let mut keys = match filter.state {
        State::Trial { .. } => vec![("Entrée", "garder"), ("espace", "désactiver")],
        State::Confirmed => vec![("espace", "désactiver")],
        State::Off(_) => vec![("espace", "activer")],
    };
    keys.push(("Suppr", "supprimer"));
    lines.push(Line::from_iter(keys.into_iter().flat_map(|(key, action)| {
        [Span::styled(format!("{key} "), STRONG), Span::styled(format!("{action}   "), DIM)]
    })));
    lines
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use netscope_proto::{Cause, Direction, Kind, Mode, Refusal};
    use ratatui::crossterm::event::KeyModifiers;

    pub fn filter(id: u64, state: State) -> Filter {
        let rule = if id.is_multiple_of(3) {
            Rule::Program { path: format!("/usr/bin/prog\x1b{id}") }
        } else {
            Rule::Traffic {
                direction: if id.is_multiple_of(2) { Direction::In } else { Direction::Out },
                card: "eno1".into(),
                network: Some("10.0.0.0/8".parse().unwrap()),
                protocol: Some(Kind::Tcp),
                port: u16::try_from(id).ok(),
            }
        };
        Filter { id, rule, mode: Some(Mode::Generic), state, blocked: Some(12) }
    }

    /// `count` filters; the last one, selected, has this state.
    pub fn with(count: u64, state: State) -> Filters {
        let mut filters = Filters::default();
        let list = (1..=count)
            .map(|id| filter(id, if id == count { state } else { State::Off(Cause::Requested) }));
        filters.receive(false, Ok(Status { filters: list.collect() }));
        filters
    }

    fn press(filters: &mut Filters, code: KeyCode) -> Option<Request> {
        let key = KeyEvent::new(code, KeyModifiers::NONE);
        filters.handle(key, &["eno1".into()], Some("eno1"))
    }

    #[test]
    fn keys_act_on_the_selected_filter() {
        let mut trial = with(4, State::Trial { milliseconds_left: 9_000 });
        assert_eq!(press(&mut trial, KeyCode::Enter), Some(Request::Confirm { id: 4 }));
        assert_eq!(press(&mut trial, KeyCode::Char(' ')), Some(Request::Disable { id: 4 }));
        assert_eq!(press(&mut trial, KeyCode::Up), None);
        assert_eq!(press(&mut trial, KeyCode::Enter), None);
        assert_eq!(press(&mut trial, KeyCode::Char(' ')), Some(Request::Enable { id: 3 }));
        assert_eq!(press(&mut trial, KeyCode::Delete), Some(Request::Delete { id: 3 }));
        assert_eq!(press(&mut Filters::default(), KeyCode::Char(' ')), None);
    }

    #[test]
    fn a_new_filter_is_selected_and_closes_the_form() {
        let mut filters = with(1, State::Confirmed);
        press(&mut filters, KeyCode::Char('n'));
        let request = press(&mut filters, KeyCode::Enter);
        assert!(matches!(request, Some(Request::Add { .. })));
        assert!(filters.is_editing());
        filters.receive(true, Err(Failure::Refused(Refusal::CardInUse)));
        assert!(filters.is_editing());
        let list = vec![filter(1, State::Confirmed), filter(2, State::Confirmed)];
        filters.receive(true, Ok(Status { filters: list }));
        assert!(!filters.is_editing());
        assert_eq!(filters.position(), 1);
    }

    #[test]
    fn a_lost_service_hides_the_old_state_but_a_refusal_does_not() {
        let mut filters = with(2, State::Confirmed);
        filters.receive(true, Err(Failure::Refused(Refusal::AlreadyListed)));
        assert_eq!(filters.list().len(), 2);
        filters.receive(false, Err(Failure::Absent));
        assert!(filters.list().is_empty());
    }
}
