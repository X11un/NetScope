//! Page "Diagnostic".

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};

use super::theme::{BAD, DIM, GOOD, STRONG, WARNING, page, text_frame};
use crate::diagnosis::{CONTACTED, Mark, Report, explain, run};
use crate::task::Task;

/// While the page is shown.
const PERIOD: Duration = Duration::from_secs(10);
/// A result older than this is told as such.
const FRESH: Duration = Duration::from_secs(20);

#[derive(Default)]
pub struct View {
    task: Task<Result<Report, String>>,
}

impl View {
    pub fn work(&mut self, shown: bool) -> bool {
        let changed = self.task.poll();
        if shown && !self.task.is_running() && self.task.is_older(PERIOD) {
            self.again();
            return true;
        }
        changed
    }

    pub fn again(&mut self) {
        self.task.start(run);
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, filtered: bool) {
        let mut lines = Vec::new();
        match &self.task.last {
            None => lines.push(Line::styled("Essai en cours…", DIM)),
            Some((_, Err(error))) => {
                lines.push(Line::styled(format!("▲ Essai impossible : {error}."), WARNING));
            }
            Some((_, Ok(report))) => {
                let explanation = explain(report);
                lines.push(Line::from(vec![
                    mark(explanation.mark),
                    Span::styled(explanation.verdict, STRONG),
                ]));
                for advice in explanation.advice {
                    lines.push(Line::from(format!("  {advice}")));
                }
                lines.push(Line::default());
                let mut before = "";
                for (state, name, text) in explanation.rows {
                    let title = if name == before { "" } else { name };
                    before = name;
                    lines.push(Line::from(vec![
                        mark(state),
                        Span::styled(format!("{title:<12}"), DIM),
                        Span::raw(text),
                    ]));
                }
            }
        }
        lines.push(Line::default());
        if filtered {
            let text = "▲ Un filtre de NetScope est actif : il peut fausser cet essai.";
            lines.push(Line::styled(text, WARNING));
        }
        if let Some((at, _)) = &self.task.last {
            let age = at.elapsed();
            let style = if age > FRESH { WARNING } else { DIM };
            let now = if self.task.is_running() { " Nouvel essai en cours…" } else { "" };
            let text = format!("Essai d'il y a {} s, refait toutes les 10 s.{now}", age.as_secs());
            lines.push(Line::styled(text, style));
        }
        lines.push(Line::styled(format!("Contacte {CONTACTED}."), DIM));
        text_frame(target, page(area), "Diagnostic", lines);
    }
}

fn mark(mark: Mark) -> Span<'static> {
    match mark {
        Mark::Good => Span::styled("● ", GOOD),
        Mark::Doubt => Span::styled("▲ ", WARNING),
        Mark::Failure => Span::styled("✗ ", BAD),
        Mark::Unknown => Span::styled("· ", DIM),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::diagnosis::tests::{good, report};
    use crate::probe::Dns;
    use std::time::Instant;

    pub fn with(case: u32) -> View {
        let mut view = View::default();
        view.task.last = match case {
            0 => None,
            1 => Some((Instant::now(), Ok(good()))),
            _ => Some((Instant::now(), Ok(report(None, Dns::Silent)))),
        };
        view
    }
}
