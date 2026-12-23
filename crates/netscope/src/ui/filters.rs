//! Page "Filtres": the filter, its trial, and what it blocked.

use std::time::{Duration, Instant};

use netscope_proto::{Filter, Request, State, Status, TRIAL_SECONDS};
use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{DIM, FRAME_WIDTH, GOOD, STRONG, WARNING, frame};
use crate::service::{Answer, Failure, describe, describe_count, describe_mode};
use crate::text::escape;

const REFUSAL_TIME: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Filters {
    /// None until the first answer.
    last: Option<Result<Status, Failure>>,
    /// Why the last key did nothing.
    refusal: Option<(Instant, Failure)>,
}

impl Filters {
    pub fn receive(&mut self, answer: Answer) {
        if answer.asked {
            self.refusal = None;
        }
        match answer.result {
            // Refused, but the filter is still what it was.
            Err(failure @ Failure::Refused(_)) if answer.asked => {
                self.refusal = Some((Instant::now(), failure));
            }
            result => self.last = Some(result),
        }
    }

    fn filter(&self) -> Option<&Filter> {
        self.last.as_ref()?.as_ref().ok()?.filter.as_ref()
    }

    pub fn confirm(&self) -> Option<Request> {
        let filter = self.filter()?;
        matches!(filter.state, State::Trial { .. }).then_some(Request::Confirm { id: filter.id })
    }

    /// Turns the filter off, or on again: with a new trial.
    pub fn toggle(&self) -> Option<Request> {
        let filter = self.filter()?;
        Some(match filter.state {
            State::Off(_) => Request::Block { address: filter.address, card: filter.card.clone() },
            _ => Request::Disable {},
        })
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        match self.filter().map(|filter| filter.state) {
            None => vec![],
            Some(State::Trial { .. }) => vec![("Entrée", "confirmer"), ("espace", "désactiver")],
            Some(State::Confirmed) => vec![("espace", "désactiver")],
            Some(State::Off(_)) => vec![("espace", "activer")],
        }
    }

    pub fn draw(&self, target: &mut Frame, area: Rect) {
        let mut lines = match &self.last {
            None => vec![Line::styled("Lecture…", DIM)],
            Some(Err(failure)) => vec![
                Line::styled(format!("▲ {failure}."), WARNING),
                Line::styled("Les filtres demandent ce service, lancé par root.", DIM),
            ],
            Some(Ok(Status { filter: None })) => vec![
                Line::from("Aucun filtre."),
                Line::styled("Pour bloquer une adresse : netscope bloquer ADRESSE CARTE", DIM),
            ],
            Some(Ok(Status { filter: Some(filter) })) => describe_filter(filter),
        };
        if let Some((since, failure)) = &self.refusal
            && since.elapsed() < REFUSAL_TIME
        {
            lines.push(Line::styled(format!("▲ {failure}."), WARNING));
        }
        let height = u16::try_from(lines.len()).unwrap_or(u16::MAX).saturating_add(3);
        let place = Rect {
            x: area.x + 1,
            y: area.y,
            width: area.width.saturating_sub(2).min(FRAME_WIDTH),
            height,
        }
        .intersection(area);
        target.render_widget(frame(vec![Span::styled("Filtres", STRONG)]), place);
        target.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }),
            place.inner(Margin::new(2, 1)),
        );
    }
}

fn describe_filter(filter: &Filter) -> Vec<Line<'static>> {
    let style = match filter.state {
        State::Trial { .. } => WARNING,
        State::Confirmed => GOOD,
        State::Off(_) => DIM,
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled("● ", style),
            Span::raw("Bloquer ce qui arrive de "),
            Span::styled(filter.address.to_string(), STRONG),
            Span::raw(format!(" sur {}", escape(filter.card.as_bytes()))),
        ]),
        Line::styled(format!("  {}", describe(filter.state)), style),
        Line::styled(
            format!("  {}, {}", describe_count(filter.blocked_packets), describe_mode(filter.mode)),
            DIM,
        ),
    ];
    if let State::Trial { milliseconds_left } = filter.state {
        // One mark for each second: full ones are left.
        let left = milliseconds_left.div_ceil(1000).min(TRIAL_SECONDS);
        let [full, empty] = [left, TRIAL_SECONDS - left]
            .map(|count| "━━".repeat(usize::try_from(count).unwrap_or(0)));
        lines.insert(
            2,
            Line::from(vec![Span::styled(format!("  {full}"), WARNING), Span::styled(empty, DIM)]),
        );
    }
    lines
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use netscope_proto::{Cause, Mode, Refusal};

    pub fn with(state: State) -> Filters {
        let filter = Filter {
            id: 4,
            address: "10.0.0.2".parse().unwrap(),
            card: "veth\x1b0".into(),
            mode: Mode::Generic,
            state,
            blocked_packets: Some(12),
        };
        let mut filters = Filters::default();
        let result = Ok(Status { filter: Some(filter) });
        filters.receive(Answer { asked: false, result });
        filters
    }

    #[test]
    fn keys_ask_for_what_the_screen_shows() {
        let trial = with(State::Trial { milliseconds_left: 9_000 });
        assert_eq!(trial.confirm(), Some(Request::Confirm { id: 4 }));
        assert_eq!(trial.toggle(), Some(Request::Disable {}));
        assert_eq!(with(State::Confirmed).confirm(), None);
        let off = with(State::Off(Cause::NotConfirmed));
        assert!(matches!(off.toggle(), Some(Request::Block { .. })));
        assert_eq!(Filters::default().toggle(), None);
    }

    #[test]
    fn a_lost_service_hides_the_old_state_but_a_refusal_does_not() {
        let mut filters = with(State::Confirmed);
        let refused = Err(Failure::Refused(Refusal::FilterAlreadyOn));
        filters.receive(Answer { asked: true, result: refused });
        assert!(filters.filter().is_some());
        filters.receive(Answer { asked: false, result: Err(Failure::Absent) });
        assert!(filters.filter().is_none());
    }
}
