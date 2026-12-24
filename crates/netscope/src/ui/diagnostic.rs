//! Page tr("Diagnostic", "Diagnosis").

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{BAD, DIM, GOOD, STRONG, WARNING, panel, text_panel, title};
use crate::diagnosis::{Mark, Report, Row, explain, run};
use crate::lang::tr;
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
        let mut rest = area;
        match &self.task.last {
            None => {
                let text = vec![Line::styled(tr("Essai en cours…", "Testing…"), DIM)];
                rest = text_panel(target, rest, tr("Diagnostic", "Diagnosis"), text);
            }
            Some((_, Err(error))) => {
                let text = vec![Line::styled(
                    tr!("▲ Essai impossible : {error}.", "▲ Cannot test: {error}."),
                    WARNING,
                )];
                rest = text_panel(target, rest, tr("Diagnostic", "Diagnosis"), text);
            }
            Some((_, Ok(report))) => {
                let explanation = explain(report);
                let mut text = vec![Line::from(vec![
                    mark(explanation.mark),
                    Span::styled(explanation.verdict, STRONG),
                ])];
                text.extend(explanation.advice.iter().map(|text| Line::from(format!("  {text}"))));
                rest = text_panel(target, rest, tr("Diagnostic", "Diagnosis"), text);
                rest = draw_chain(target, rest, &explanation.rows);
            }
        }
        let mut notes = Vec::new();
        if filtered {
            let text = tr(
                " ▲ Un filtre de NetScope est actif : il peut fausser cet essai.",
                " ▲ A NetScope filter is active: it can distort this test.",
            );
            notes.push(Line::styled(text, WARNING));
        }
        if let Some((at, _)) = &self.task.last {
            let age = at.elapsed();
            if age > FRESH {
                let text = tr!(" ▲ Essai d'il y a {} s", " ▲ Tested {} s ago", age.as_secs());
                notes.push(Line::styled(text, WARNING));
            }
        }
        notes.push(Line::styled(
            tr(
                " Contacte Cloudflare et Quad9 toutes les 10 s.",
                " Contacts Cloudflare and Quad9 every 10 s.",
            ),
            DIM,
        ));
        target.render_widget(Paragraph::new(notes).wrap(Wrap { trim: false }), rest);
    }
}

/// From this machine to the names of the Internet: a panel for each link, in
/// the order of the trip. Returns what is left under them.
fn draw_chain(target: &mut Frame, area: Rect, rows: &[Row]) -> Rect {
    const ARROW: u16 = 3;
    let mut links: Vec<&[Row]> = rows.chunk_by(|a, b| a.link == b.link).collect();
    links.truncate(4);
    let count = u16::try_from(links.len()).unwrap_or(1).max(1);
    let widths: Vec<u16> = links
        .iter()
        .map(|rows| {
            let widths = rows.iter().flat_map(|row| [&row.subject, &row.state]);
            let widest = widths.map(|text| text.chars().count()).max().unwrap_or(0);
            u16::try_from(widest + 6).unwrap_or(u16::MAX)
        })
        .collect();
    let needed = widths.iter().fold(ARROW * (count - 1), |sum, width| sum.saturating_add(*width));
    // Nothing is cut to draw the trip as a line.
    if needed > area.width {
        let mut last = "";
        let lines = rows.iter().map(|row| {
            let link = if row.link == last { "" } else { row.link };
            last = row.link;
            Line::from(vec![
                Span::styled(format!("{link:<12}"), DIM),
                mark(row.mark),
                Span::raw(format!("{} ", row.subject)),
                Span::styled(row.state.clone(), DIM),
            ])
        });
        return text_panel(target, area, tr("Trajet", "Path"), lines.collect());
    }
    let lines = links.iter().map(|rows| 2 * rows.len()).max().unwrap_or(0);
    let height = u16::try_from(lines + 2).unwrap_or(u16::MAX).min(area.height);
    let mut x = area.x;
    for (rows, width) in links.into_iter().zip(widths) {
        let width = width + (area.width - needed) / count;
        if x > area.x && height > 2 {
            // One way that works is enough to go on.
            let works = rows.iter().any(|row| row.mark == Mark::Good);
            let state = if works { Mark::Good } else { rows[0].mark };
            let place = Rect { x: x - ARROW, y: area.y + height / 2, width: ARROW, height: 1 };
            target.render_widget(Line::styled("━━▶", mark(state).style), place);
        }
        let place = Rect { x, y: area.y, width, height };
        let inside = panel(target, place, title(rows[0].link), Line::default());
        let lines = rows.iter().flat_map(|row| {
            let subject = Line::from(vec![mark(row.mark), Span::raw(row.subject.clone())]);
            [subject, Line::styled(format!("  {}", row.state), DIM)]
        });
        target.render_widget(Paragraph::new(lines.collect::<Vec<_>>()), inside);
        x += width + ARROW;
    }
    Rect { y: area.y + height, height: area.height - height, ..area }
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
