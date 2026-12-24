//! Colours and shapes shared by all pages.
//!
//! Green, orange and red are only for states. Colours come from the 256-colour
//! palette, which nearly every terminal has; crossterm honours `NO_COLOR`.

use std::ops::Range;

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph, Wrap};

use crate::lang::{Words, tr};
use crate::settings::Theme;
use crate::text::{Unit, rate};

pub const ACCENT: Style = Style::new().fg(Color::Indexed(111)).add_modifier(Modifier::BOLD);
pub const GOOD: Style = Style::new().fg(Color::Indexed(78));
pub const WARNING: Style = Style::new().fg(Color::Indexed(215));
pub const BAD: Style = Style::new().fg(Color::Indexed(203)).add_modifier(Modifier::BOLD);
/// Names of facts, keys, axes, zeros and small remarks. What is worth reading
/// has the usual colour, and the rest is not shown.
pub const DIM: Style = Style::new().fg(Color::Indexed(245));
pub const STRONG: Style = Style::new().add_modifier(Modifier::BOLD);
/// The current tab, and the field being typed.
pub const ACTIVE: Style =
    Style::new().fg(Color::Indexed(234)).bg(Color::Indexed(111)).add_modifier(Modifier::BOLD);
/// Under the selected row. It sets both colours, for light terminals too.
pub const SELECTED: Style = Style::new().fg(Color::Indexed(255)).bg(Color::Indexed(237));
const BORDER: Style = Style::new().fg(Color::Indexed(240));

/// Each colour of the theme `Night`, and what replaces it in `Light`, `Forest`
/// and `Plain`.
const COLOURS: [(u8, [u8; 3]); 20] = [
    // Titles, keys and the current tab; the text of the tab; small graphs.
    (111, [25, 114, 255]),
    (234, [255, 234, 234]),
    (67, [67, 71, 246]),
    // States.
    (78, [28, 78, 78]),
    (215, [130, 215, 215]),
    (203, [160, 203, 203]),
    // Secondary text, borders, and the selected row.
    (245, [242, 245, 245]),
    (240, [247, 239, 240]),
    (255, [232, 255, 255]),
    (237, [253, 236, 237]),
    // Received: text, then graph.
    (80, [30, 120, 252]),
    (30, [116, 28, 240]),
    (37, [73, 34, 243]),
    (44, [37, 71, 247]),
    (123, [23, 157, 254]),
    // Sent.
    (177, [90, 186, 249]),
    (97, [182, 100, 239]),
    (134, [176, 142, 242]),
    (171, [133, 149, 246]),
    (219, [53, 229, 253]),
];

/// Gives a screen already drawn the colours of the theme.
pub fn paint(buffer: &mut Buffer, theme: Theme) {
    let column = match theme {
        Theme::Night => return,
        Theme::Light => 0,
        Theme::Forest => 1,
        Theme::Plain => 2,
    };
    let replace = |colour: &mut Color| {
        if let Color::Indexed(index) = colour
            && let Some((_, others)) = COLOURS.iter().find(|(night, _)| night == index)
        {
            *index = others[column];
        }
    };
    for cell in &mut buffer.content {
        replace(&mut cell.fg);
        replace(&mut cell.bg);
    }
}

/// From this width, two panels stand side by side.
pub const WIDE: u16 = 104;

/// One direction of the traffic.
pub struct Way {
    pub title: Words,
    pub arrow: &'static str,
    pub text: Style,
    /// Of the graph, from bottom to top.
    pub shades: [Color; 5],
}

pub const RECEIVED: Way = Way {
    title: ("Réception", "Received"),
    arrow: "↓",
    text: Style::new().fg(Color::Indexed(80)).add_modifier(Modifier::BOLD),
    shades: [
        Color::Indexed(30),
        Color::Indexed(37),
        Color::Indexed(44),
        Color::Indexed(80),
        Color::Indexed(123),
    ],
};

pub const SENT: Way = Way {
    title: ("Envoi", "Sent"),
    arrow: "↑",
    text: Style::new().fg(Color::Indexed(177)).add_modifier(Modifier::BOLD),
    shades: [
        Color::Indexed(97),
        Color::Indexed(134),
        Color::Indexed(171),
        Color::Indexed(177),
        Color::Indexed(219),
    ],
};

/// What a click does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Page(usize),
    /// A row of the list of the page.
    Row(usize),
    /// A row of the list of programs, shown on another page.
    Program(usize),
    /// A period of the page of the programs.
    Period(usize),
}

/// The places of the last screen that can be clicked.
pub type Clicks = Vec<(Rect, Target)>;

/// A rounded panel, with its title and what goes in the opposite corner.
/// Returns the inside.
pub fn panel(target: &mut Frame, area: Rect, title: Line<'static>, corner: Line<'static>) -> Rect {
    let pad = |line: Line<'static>| {
        let mut spans = vec![Span::raw(" ")];
        spans.extend(line.spans);
        spans.push(Span::raw(" "));
        // Without it, a text without colour takes the one of the border.
        Line::from(spans).style(Style::new().fg(Color::Reset).patch(line.style))
    };
    // In a narrow window the title is worth more than the corner.
    let both = title.width() + corner.width() + 8 <= usize::from(area.width);
    let mut block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(BORDER)
        .title_top(pad(title));
    if both && corner.width() > 0 {
        block = block.title_top(pad(corner).alignment(Alignment::Right));
    }
    target.render_widget(block, area);
    area.inner(Margin::new(2, 1))
}

pub fn title(text: &'static str) -> Line<'static> {
    Line::styled(text, ACCENT)
}

/// Lines that `text` takes in a panel of this width, borders included.
pub fn wrapped_height(text: &[Line], width: u16) -> u16 {
    let width = usize::from(width.saturating_sub(4)).max(1);
    let count: usize = text.iter().map(|line| line.width().div_ceil(width).max(1)).sum();
    u16::try_from(count).unwrap_or(u16::MAX).saturating_add(2)
}

/// A panel as high as its text. Returns what is left under it.
pub fn text_panel(
    target: &mut Frame,
    area: Rect,
    name: &'static str,
    text: Vec<Line<'static>>,
) -> Rect {
    let height = wrapped_height(&text, area.width).min(area.height);
    let inside = panel(target, Rect { height, ..area }, title(name), Line::default());
    target.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }), inside);
    Rect { y: area.y + height, height: area.height - height, ..area }
}

/// A list and its details: side by side in a wide window, one above the other
/// in a narrow one, and only the list in a small one. `wanted` is the height
/// that the list needs.
pub fn split(area: Rect, wanted: u16, details: u16) -> (Rect, Option<Rect>) {
    if area.width >= WIDE {
        let [list, side] =
            Layout::horizontal([Constraint::Percentage(54), Constraint::Percentage(46)])
                .areas(area);
        return (list, Some(side));
    }
    if area.height < details + 4 {
        return (area, None);
    }
    let height = wanted.min(area.height - details).min((area.height / 2).max(4));
    let below = Rect { y: area.y + height, height: area.height - height, ..area };
    (Rect { height, ..area }, Some(below))
}

/// A row with its text on the left and the rest on the right.
pub fn row(
    left: Vec<Span<'static>>,
    right: Vec<Span<'static>>,
    width: usize,
    selected: bool,
) -> Line<'static> {
    let used: usize = left.iter().chain(&right).map(Span::width).sum();
    let mut spans = left;
    spans.push(Span::raw(" ".repeat(width.saturating_sub(used))));
    spans.extend(right);
    Line::from(spans).style(if selected { SELECTED } else { Style::new() })
}

pub fn marker(selected: bool) -> Span<'static> {
    if selected { Span::styled("▌ ", ACCENT) } else { Span::raw("  ") }
}

/// Both rates of a row: "  ↓ 88,3 ko/s  ↑ 1,0 ko/s". None is not zero. In a
/// narrow row, the name is worth more than the rates.
pub fn amount(
    received: Option<f64>,
    sent: Option<f64>,
    unit: Unit,
    width: usize,
) -> Vec<Span<'static>> {
    const NAME: usize = 14;
    let wide = unit.rate_width();
    let shown = (width.saturating_sub(NAME) / (wide + 4)).min(2);
    let rates = [(&RECEIVED, received), (&SENT, sent)].into_iter().take(shown);
    rates
        .map(|(way, value)| {
            let style = if value.is_some_and(|rate| rate > 0.0) { way.text } else { DIM };
            let text = match value {
                None => "—".into(),
                // Many rows are quiet: they must not hide the others.
                Some(0.0) => "0".into(),
                Some(value) => rate(value, unit),
            };
            Span::styled(format!("  {} {text:>wide$}", way.arrow), style)
        })
        .collect()
}

/// Columns left by `right` in a row.
pub fn room(width: usize, right: &[Span]) -> usize {
    width.saturating_sub(right.iter().map(Span::width).sum())
}

const BARS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// The last seconds on one line, the present on the right, each compared with
/// the highest one. `at` gives the rate of each age.
pub fn sparkline(at: impl Fn(usize) -> Option<f64>, width: usize) -> Span<'static> {
    // Under 1 ko/s everything looks quiet.
    let top = (0..width).filter_map(&at).fold(1000.0, f64::max);
    let bars = (0..width).rev().map(|age| match at(age) {
        Some(rate) if rate > 0.0 => BARS[((rate / top * 8.0).ceil() as usize).clamp(1, 8)],
        _ => ' ',
    });
    Span::styled(bars.collect::<String>(), Style::new().fg(Color::Indexed(67)))
}

/// Bars that fill `area`, the present on the right. `values` starts with the
/// present. Returns the columns used.
pub fn columns(target: &mut Frame, area: Rect, values: &[f64]) -> usize {
    let count = values.len().max(1);
    // With a space between two bars, if there is room.
    let step = (usize::from(area.width) / count).clamp(1, 6);
    let bar = step.saturating_sub(1).max(1);
    let shown = values.iter().take(usize::from(area.width) / step);
    let top = shown.clone().copied().fold(1.0, f64::max);
    let rows = usize::from(area.height);
    let levels: Vec<usize> = shown
        .rev()
        .map(|value| match value {
            0.0 => 0,
            value => ((value / top * (rows * 8) as f64).ceil() as usize).max(1),
        })
        .collect();
    let lines = (0..rows).rev().map(|row| {
        let line: String = levels
            .iter()
            .map(|level| {
                let character = BARS[level.saturating_sub(row * 8).min(8)];
                format!("{:<step$}", String::from(character).repeat(bar))
            })
            .collect();
        let shade = RECEIVED.shades[row * RECEIVED.shades.len() / rows];
        Line::styled(line, Style::new().fg(shade))
    });
    target.render_widget(Paragraph::new(lines.collect::<Vec<_>>()), area);
    levels.len() * step
}

/// Which items of a long list to show in `height` lines, so that the selected
/// one is visible, and how many are hidden. If some are, one line is kept to
/// tell it.
pub fn window(total: usize, selected: usize, height: usize) -> (Range<usize>, usize) {
    let room = if total > height && height >= 2 { height - 1 } else { height };
    let first = (selected + 1).saturating_sub(room).min(total);
    let last = first.saturating_add(room).min(total);
    (first..last, total - (last - first))
}

/// A list in a panel already drawn: the rows around the selected one, how many
/// are hidden, and where to click.
pub fn list(
    target: &mut Frame,
    inside: Rect,
    (total, selected, what): (usize, usize, &str),
    row: impl Fn(usize) -> Line<'static>,
    click: impl Fn(usize) -> Target,
    clicks: &mut Clicks,
) {
    let (shown, hidden) = window(total, selected, inside.height.into());
    let mut lines = Vec::new();
    for (i, y) in shown.zip(inside.y..inside.bottom()) {
        lines.push(row(i));
        clicks.push((Rect { y, height: 1, ..inside }, click(i)));
    }
    if hidden > 0 {
        let many = hidden > 1;
        let plural = if many { "s" } else { "" };
        // "addresses"
        let ending = if many && what.ends_with('s') { "es" } else { plural };
        let text =
            tr!("  … {hidden} autre{plural} {what}{plural}", "  … {hidden} more {what}{ending}");
        lines.push(Line::styled(text, DIM));
    }
    target.render_widget(Paragraph::new(lines), inside);
}

/// Keys and what they do, as in the footer.
pub fn keys(keys: &[(&'static str, &'static str)]) -> Line<'static> {
    Line::from_iter(keys.iter().flat_map(|(key, action)| {
        [Span::styled(format!(" {key} "), ACCENT), Span::styled(format!("{action}  "), DIM)]
    }))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Whether every colour of a screen of `Night` has one in the others.
    pub fn is_known(buffer: &Buffer) -> bool {
        buffer.content.iter().flat_map(|cell| [cell.fg, cell.bg]).all(|colour| match colour {
            Color::Indexed(index) => COLOURS.iter().any(|(night, _)| *night == index),
            other => other == Color::Reset,
        })
    }
}
