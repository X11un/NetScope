//! Page "Débit": the last minute of one card, and a line for each card.

use ratatui::Frame;
use ratatui::layout::{Margin, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::theme::{DIM, GOOD, GRAPH_ROWS, RECEIVED, SENT, STRONG, WARNING, Way, frame};
use crate::link::{Link, State};
use crate::text::{Unit, rate, shorten, size};
use crate::traffic::{Card, HISTORY, Rates};

const SCALE_WIDTH: usize = 10;
/// Columns of the frame that are not the graph: borders, spaces and scale.
const FRAME_MARGIN: usize = SCALE_WIDTH + 5;
/// Lines of the frame other than the two graphs.
const FRAME_LINES: usize = 6;
/// Under this width, or without room for one graph row, only the list is shown.
const MIN_COLUMNS: usize = 20;
const NAME_WIDTH: usize = 16;

pub struct View<'a> {
    pub cards: &'a [Card],
    /// Position in `cards`.
    pub selected: usize,
    pub unit: Unit,
    /// The last reading failed: what is shown is old.
    pub stale: bool,
}

pub fn draw(target: &mut Frame, area: Rect, view: &View) {
    let Some(card) = view.cards.get(view.selected) else {
        let text = if view.stale { "" } else { "  Aucune carte réseau." };
        target.render_widget(Paragraph::new(text), area);
        return;
    };
    let height = usize::from(area.height);
    // One column stays free on each side.
    let columns = usize::from(area.width).saturating_sub(FRAME_MARGIN + 2).min(HISTORY);
    let list_lines = view.cards.len().clamp(1, 3);
    let rows = (height.saturating_sub(FRAME_LINES + list_lines) / 2).min(GRAPH_ROWS);

    let mut list = area;
    if rows > 0 && columns >= MIN_COLUMNS {
        let [width, lines] = [columns + FRAME_MARGIN, FRAME_LINES + 2 * rows]
            .map(|n| u16::try_from(n).unwrap_or(u16::MAX));
        let place = Rect { x: area.x + 1, y: area.y, width, height: lines }.intersection(area);
        draw_card(target, place, card, columns, rows, view);
        list.y += place.height;
        list.height -= place.height;
    }
    draw_list(target, list, view);
}

fn state(link: &Link) -> (&'static str, Style) {
    match link.state {
        State::Connected if link.loopback => ("interne à la machine", GOOD),
        State::Connected => ("connectée", GOOD),
        State::NoSignal => ("non connectée", WARNING),
        State::Disabled => ("désactivée", DIM),
    }
}

fn draw_card(
    target: &mut Frame,
    area: Rect,
    card: &Card,
    columns: usize,
    rows: usize,
    view: &View,
) {
    let &View { unit, stale, .. } = view;
    let (text, style) = state(&card.link);
    let block = frame(vec![
        Span::styled(shorten(&card.link.name, columns / 2), STRONG),
        Span::styled(format!(" ● {text}"), if stale { DIM } else { style }),
    ]);
    let mut lines = Vec::with_capacity(usize::from(area.height));
    for (way, rates) in [(&RECEIVED, &card.received), (&SENT, &card.sent)] {
        let scale = scale_for(rates.maximum().unwrap_or(0.0), unit);
        lines.push(figures(way, rates, usize::from(area.width).saturating_sub(4), view));
        lines.extend(
            (0..rows).rev().map(|row| graph_row(way, rates, (scale, unit), row, rows, columns)),
        );
    }
    lines.push(time_axis(columns));
    lines.push(totals(&card.link, columns));
    target.render_widget(block, area);
    target.render_widget(Paragraph::new(lines), area.inner(Margin::new(2, 1)));
}

/// "↓ Réception  88,3 ko/s  moy.  651 ko/s  max.  4,0 Mo/s", as far as it fits.
fn figures(way: &Way, rates: &Rates, width: usize, view: &View) -> Line<'static> {
    let show =
        |value: Option<f64>| value.map_or_else(|| "—".into(), |value| rate(value, view.unit));
    let wide = view.unit.rate_width();
    let current = if view.stale { None } else { rates.current() };
    let mut spans = vec![Span::styled(format!("{} {:>wide$}", way.title, show(current)), way.text)];
    let mut used = 12 + wide;
    for (label, value) in [("max.", rates.maximum()), ("moy.", rates.average())] {
        used += 7 + wide;
        if used <= width {
            // The maximum is the last to go, but the mean is shown before it.
            spans.insert(1, Span::raw(format!(" {:>wide$}", show(value))));
            spans.insert(1, Span::styled(format!("  {label}"), DIM));
        }
    }
    Line::from(spans)
}

/// The first of 1, 2, 5, 10, 20... thousand units that is enough, so that the
/// scale does not move at each new maximum. In bytes per second.
fn scale_for(maximum: f64, unit: Unit) -> f64 {
    let maximum = maximum * unit.per_byte();
    let mut scale = 1000.0;
    for factor in [2.0, 2.5, 2.0].into_iter().cycle() {
        if scale >= maximum {
            break;
        }
        scale *= factor;
    }
    scale / unit.per_byte()
}

/// Height of a bar in eighths of a row; at least one if there is any traffic.
fn bar_height(rate: f64, scale: f64, rows: usize) -> usize {
    if rate <= 0.0 {
        return 0;
    }
    let full = rows * 8;
    let height = (rate / scale * full as f64) as usize;
    height.clamp(1, full)
}

/// One row of a graph, `row` 0 at the bottom. The present is on the left.
fn graph_row(
    way: &Way,
    rates: &Rates,
    (scale, unit): (f64, Unit),
    row: usize,
    rows: usize,
    columns: usize,
) -> Line<'static> {
    const BARS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let label = if row + 1 == rows {
        rate(scale, unit).replace(",0", "")
    } else if row == 0 {
        "0".into()
    } else {
        String::new()
    };
    let shade = Style::new().fg(way.shades[row * GRAPH_ROWS / rows]);
    let mut spans = vec![Span::styled(format!("{label:>SCALE_WIDTH$} "), DIM)];
    let mut run = String::new();
    let mut run_style = shade;
    for age in 0..columns {
        let height = rates.at(age).map(|rate| bar_height(rate, scale, rows));
        let (bar, style) = match height {
            // Measured, without traffic: not the same as not measured.
            Some(0) if row == 0 => (BARS[1], DIM),
            Some(height) => (BARS[height.saturating_sub(row * 8).min(8)], shade),
            None => (' ', shade),
        };
        if style != run_style {
            spans.push(Span::styled(std::mem::take(&mut run), run_style));
            run_style = style;
        }
        run.push(bar);
    }
    spans.push(Span::styled(run, run_style));
    Line::from(spans)
}

fn time_axis(columns: usize) -> Line<'static> {
    let past = format!("il y a {columns} s");
    let width = columns.saturating_sub("maintenant".len());
    Line::styled(format!("{:SCALE_WIDTH$} maintenant{past:>width$}", ""), DIM)
}

fn totals(link: &Link, columns: usize) -> Line<'static> {
    let label = if columns >= 49 { "Total depuis la création de la carte" } else { "Total" };
    Line::from(vec![
        Span::styled(label, DIM),
        Span::styled(format!("  {}", RECEIVED.arrow), RECEIVED.text),
        Span::raw(format!(" {:>7}", size(link.received as f64))),
        Span::styled(format!("  {}", SENT.arrow), SENT.text),
        Span::raw(format!(" {:>7}", size(link.sent as f64))),
    ])
}

fn draw_list(target: &mut Frame, area: Rect, view: &View) {
    let total = view.cards.len();
    let mut height = usize::from(area.height);
    // Cards that do not fit are counted on the last line, never just dropped.
    if total > height && height >= 2 {
        height -= 1;
    }
    let first = (view.selected + 1).saturating_sub(height);
    let mut lines: Vec<Line> = view
        .cards
        .iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(position, card)| list_line(card, position == view.selected, view))
        .collect();
    if lines.len() < total {
        let hidden = total - lines.len();
        let plural = if hidden > 1 { "s" } else { "" };
        lines.push(Line::styled(format!("   … {hidden} autre{plural} carte{plural}"), DIM));
    }
    target.render_widget(Paragraph::new(lines), area);
}

fn list_line(card: &Card, selected: bool, view: &View) -> Line<'static> {
    let &View { unit, stale, .. } = view;
    let wide = unit.rate_width();
    let (text, dot) = state(&card.link);
    let name = shorten(&card.link.name, NAME_WIDTH);
    let mut spans = vec![
        Span::styled(if selected { " ▸ " } else { "   " }, STRONG),
        Span::styled("● ", if stale { DIM } else { dot }),
        Span::styled(format!("{name:<NAME_WIDTH$}"), if selected { STRONG } else { Style::new() }),
    ];
    for (way, rates) in [(&RECEIVED, &card.received), (&SENT, &card.sent)] {
        let current = if stale { None } else { rates.current() };
        let style = if current.is_some_and(|rate| rate > 0.0) { way.text } else { DIM };
        let value = current.map_or_else(|| "—".into(), |value| rate(value, unit));
        spans.push(Span::styled(format!("  {} {value:>wide$}", way.arrow), style));
    }
    if card.link.state != State::Connected {
        spans.push(Span::styled(format!("  {text}"), DIM));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scale_follows_1_2_5() {
        for (maximum, scale) in
            [(0.0, 1e3), (1000.0, 1e3), (1001.0, 2e3), (4e3, 5e3), (6e3, 1e4), (4.1e6, 5e6)]
        {
            assert_eq!(scale_for(maximum, Unit::Bytes), scale);
        }
        // 308 Mo/s is 2,464 Gbit/s: the scale is 5 Gbit/s.
        assert_eq!(scale_for(308e6, Unit::Bits), 5e9 / 8.0);
    }

    #[test]
    fn any_traffic_is_visible_and_nothing_overflows() {
        assert_eq!(bar_height(0.0, 1e6, 5), 0);
        assert_eq!(bar_height(1.0, 1e6, 5), 1);
        assert_eq!(bar_height(5e5, 1e6, 5), 20);
        assert_eq!(bar_height(2e6, 1e6, 5), 40);
    }
}
