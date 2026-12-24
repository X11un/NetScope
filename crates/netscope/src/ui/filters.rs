//! Page tr("Filtres", "Filters"): the list of the filters, the selected one, and the form.

use std::time::{Duration, Instant};

use netscope_proto::{Direction, Filter, Options, Request, Rule, State, Status, TRIAL_SECONDS};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Clear;

use super::form::{Form, Outcome};
use super::theme::{
    ACCENT, Clicks, DIM, GOOD, RECEIVED, SENT, STRONG, Target, WARNING, keys, list, marker, panel,
    row, split, text_panel, title, wrapped_height,
};
use crate::lang::tr;
use crate::service::{Failure, describe, describe_count, describe_rule, label};
use crate::text::shorten;

const REFUSAL_TIME: Duration = Duration::from_secs(5);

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

    /// None without the service.
    pub fn options(&self) -> Option<Options> {
        match &self.last {
            Some(Ok(status)) => Some(status.options),
            _ => None,
        }
    }

    /// Whether a filter can disturb the diagnosis.
    pub fn any_active(&self) -> bool {
        self.list().iter().any(is_on)
    }

    fn position(&self) -> usize {
        self.list().iter().position(|filter| Some(filter.id) == self.selected).unwrap_or(0)
    }

    pub fn pick(&mut self, wanted: usize) {
        if let Some(id) = self.list().get(wanted).map(|filter| filter.id) {
            self.selected = Some(id);
        }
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
            KeyCode::Up => self.pick(position.saturating_sub(1)),
            KeyCode::Down => self.pick(position + 1),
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
                ("↑↓", tr("champ", "field")),
                ("←→", tr("choix", "choice")),
                (tr("Entrée", "Enter"), tr("essayer 15 s", "try for 15 s")),
                (tr("Échap", "Esc"), tr("annuler", "cancel")),
            ];
        }
        let mut keys = vec![("n", tr("nouveau", "new")), ("b", tr("programme", "program"))];
        if !self.list().is_empty() {
            keys.insert(0, ("↑↓", tr("filtre", "filter")));
            keys.push(("x", tr("tout désactiver", "turn all off")));
        }
        keys
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, clicks: &mut Clicks) {
        let filters = self.list();
        let mut message = match &self.last {
            None => vec![Line::styled(tr("Lecture…", "Reading…"), DIM)],
            Some(Err(failure)) => vec![
                Line::styled(format!("▲ {failure}."), WARNING),
                Line::styled(
                    tr(
                        "Pour l'installer, depuis le projet : sudo scripts/install.sh",
                        "To install it, from the project: sudo scripts/install.sh",
                    ),
                    DIM,
                ),
            ],
            Some(Ok(_)) if filters.is_empty() => {
                vec![Line::from(tr("Aucun filtre : tout passe.", "No filter: everything passes."))]
            }
            Some(Ok(_)) => vec![],
        };
        if matches!(&self.last, Some(Ok(status)) if status.unsaved) {
            let text = tr(
                "▲ Liste non enregistrée : perdue à l'arrêt du service.",
                "▲ List not saved: lost when the service stops.",
            );
            message.push(Line::styled(text, WARNING));
        }
        if let Some((since, failure)) = &self.refusal
            && since.elapsed() < REFUSAL_TIME
        {
            message.push(Line::styled(format!("▲ {failure}."), WARNING));
        }
        let selected = self.position();
        if let Some(filter) = filters.get(selected) {
            let mut details = describe_filter(filter);
            details.extend(message);
            let wanted = u16::try_from(filters.len()).unwrap_or(u16::MAX).saturating_add(2);
            let needed = wrapped_height(&details, area.width);
            let (top, side) = split(area, wanted, needed);
            let active = filters.iter().filter(|filter| is_on(filter)).count();
            let corner = Line::styled(
                tr!("{active} sur {} actifs", "{active} of {} active", filters.len()),
                DIM,
            );
            let inside = panel(target, top, title(tr("Filtres", "Filters")), corner);
            let line = |i: usize| list_line(&filters[i], i == selected, inside.width.into());
            list(
                target,
                inside,
                (filters.len(), selected, tr("filtre", "filter")),
                line,
                Target::Row,
                clicks,
            );
            if let Some(side) = side {
                text_panel(target, side, tr("Détail", "Details"), details);
            }
        } else {
            text_panel(target, area, tr("Filtres", "Filters"), message);
        }
        if let Some(form) = &self.form {
            // Over the list, whose rows can no longer be clicked.
            clicks.retain(|(_, target)| matches!(target, Target::Page(_)));
            let text = form.lines();
            let width = area.width.min(74);
            let height = wrapped_height(&text, width).min(area.height);
            let place = area.centered(Constraint::Length(width), Constraint::Length(height));
            target.render_widget(Clear, place);
            text_panel(target, place, tr("Nouveau filtre", "New filter"), text);
        }
    }

    /// The filters that are on, for the header of every page.
    pub fn summary(&self) -> Span<'static> {
        let filters = match &self.last {
            None => return Span::raw(""),
            Some(Err(_)) => return Span::styled(tr("○ sans service", "○ no service"), DIM),
            Some(Ok(status)) => &status.filters,
        };
        let trial = filters.iter().filter_map(|filter| match filter.state {
            State::Trial { milliseconds_left } => Some(milliseconds_left.div_ceil(1000)),
            _ => None,
        });
        if let Some(seconds) = trial.min() {
            return Span::styled(tr!("▲ essai {seconds} s", "▲ trial {seconds} s"), WARNING);
        }
        match filters.iter().filter(|filter| is_on(filter)).count() {
            0 => Span::styled(tr("○ aucun filtre", "○ no filter"), DIM),
            1 => Span::styled(tr("● 1 filtre", "● 1 filter"), GOOD),
            count => Span::styled(tr!("● {count} filtres", "● {count} filters"), GOOD),
        }
    }
}

fn is_on(filter: &Filter) -> bool {
    !matches!(filter.state, State::Off(_))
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
            tr!("essai {:>2} s", "trial {:>2} s", milliseconds_left.div_ceil(1000))
        }
        State::Confirmed => tr("actif", "active").into(),
        State::Off(_) => tr("désactivé", "off").into(),
    };
    let blocked = match filter.blocked {
        _ if !is_on(filter) => String::new(),
        Some(count) => tr!("{count} bloqués", "{count} blocked"),
        None => tr("? bloqués", "? blocked").into(),
    };
    let right = Span::styled(format!("  {blocked:>14}  {state:>9}"), style);
    let (arrow, arrow_style) = match &filter.rule {
        Rule::Traffic { direction: Direction::In, .. } => ("↓ ", RECEIVED.text),
        Rule::Traffic { .. } => ("↑ ", SENT.text),
        Rule::Program { .. } => ("◆ ", ACCENT),
    };
    let on = is_on(filter);
    let text = shorten(&label(&filter.rule), width.saturating_sub(6 + right.width()));
    let left = vec![
        marker(selected),
        Span::styled(if on { "● " } else { "○ " }, style),
        Span::styled(arrow, if on { arrow_style } else { DIM }),
        Span::styled(text, if selected { STRONG } else { Style::new() }),
    ];
    row(left, vec![right], width, selected)
}

fn describe_filter(filter: &Filter) -> Vec<Line<'static>> {
    let style = state_style(filter.state);
    let mut lines = vec![Line::from(vec![
        Span::raw(tr("Bloquer ", "Block ")),
        Span::raw(describe_rule(&filter.rule)),
    ])];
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
    lines.push(Line::styled(describe_count(filter), DIM));
    if let Rule::Program { .. } = filter.rule {
        lines.push(Line::styled(
            tr(
                "Vaut pour ce fichier : pas pour une copie placée ailleurs.",
                "For this file: not for a copy placed elsewhere.",
            ),
            DIM,
        ));
    }
    let mut actions = match filter.state {
        State::Trial { .. } => vec![
            (tr("Entrée", "Enter"), tr("garder", "keep")),
            (tr("espace", "space"), tr("désactiver", "turn off")),
        ],
        State::Confirmed => vec![(tr("espace", "space"), tr("désactiver", "turn off"))],
        State::Off(_) => vec![(tr("espace", "space"), tr("activer", "turn on"))],
    };
    actions.push((tr("Suppr", "Del"), tr("supprimer", "delete")));
    lines.push(Line::default());
    // One on each line: a key is never cut from what it does.
    lines.extend(actions.iter().map(|action| keys(&[*action])));
    lines
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use netscope_proto::{Cause, Kind, Mode, Refusal};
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
    impl Filters {
        pub fn with_options(mut self, options: Options) -> Self {
            if let Some(Ok(status)) = &mut self.last {
                status.options = options;
            }
            self
        }
    }

    pub fn with(count: u64, state: State) -> Filters {
        let mut filters = Filters::default();
        let list = (1..=count)
            .map(|id| filter(id, if id == count { state } else { State::Off(Cause::Requested) }));
        filters.receive(
            false,
            Ok(Status { filters: list.collect(), unsaved: false, ..Status::default() }),
        );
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
        filters.receive(true, Ok(Status { filters: list, unsaved: false, ..Status::default() }));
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
