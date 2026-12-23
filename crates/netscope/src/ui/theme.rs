//! Colours and shapes shared by all pages.
//!
//! Green, orange and red are only for states. Colours come from the 256-colour
//! palette, which nearly every terminal has; crossterm honours `NO_COLOR`.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType};

pub const GOOD: Style = Style::new().fg(Color::Green);
pub const WARNING: Style = Style::new().fg(Color::Indexed(208));
/// Secondary text, borders and axes.
pub const DIM: Style = Style::new().fg(Color::Indexed(244));
pub const STRONG: Style = Style::new().add_modifier(Modifier::BOLD);
pub const ACTIVE_TAB: Style =
    Style::new().fg(Color::Indexed(255)).bg(Color::Indexed(238)).add_modifier(Modifier::BOLD);

/// Of the frame of every page.
pub const FRAME_WIDTH: u16 = 75;

pub const GRAPH_ROWS: usize = 5;

/// One direction of the traffic.
pub struct Way {
    pub title: &'static str,
    pub arrow: &'static str,
    pub text: Style,
    /// Of the graph, from bottom to top.
    pub shades: [Color; GRAPH_ROWS],
}

pub const RECEIVED: Way = Way {
    title: "↓ Réception",
    arrow: "↓",
    text: Style::new().fg(Color::Indexed(44)).add_modifier(Modifier::BOLD),
    shades: [
        Color::Indexed(30),
        Color::Indexed(37),
        Color::Indexed(44),
        Color::Indexed(80),
        Color::Indexed(123),
    ],
};

pub const SENT: Way = Way {
    title: "↑ Envoi    ",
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

/// The rounded frame of every page: `╭─ title ───╮`.
pub fn frame<'a>(title: Vec<Span<'a>>) -> Block<'a> {
    let mut line = vec![Span::styled("─ ", DIM)];
    line.extend(title);
    line.push(Span::raw(" "));
    Block::bordered().border_type(BorderType::Rounded).border_style(DIM).title(Line::from(line))
}
