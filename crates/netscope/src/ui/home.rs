//! Page "Accueil": the traffic of one card, all the cards, and the programs
//! that use the network the most.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::theme::{
    Clicks, DIM, GOOD, RECEIVED, SENT, STRONG, Target, WARNING, WIDE, amount, list, marker, panel,
    room, row, sparkline, title,
};
use super::{graph, programs};
use crate::lang::tr;
use crate::link::{Link, State};
use crate::text::{Unit, shorten, size};
use crate::traffic::Card;

/// Lines of the smallest useful graph, borders included.
const MIN_GRAPH: u16 = 5;
const SPARK: usize = 12;

pub struct View<'a> {
    pub cards: &'a [Card],
    /// Position in `cards`.
    pub selected: usize,
    pub unit: Unit,
    /// The last reading failed: what is shown is old.
    pub stale: bool,
    pub programs: &'a programs::View,
}

pub fn draw(target: &mut Frame, area: Rect, view: &View, clicks: &mut Clicks) {
    let Some(card) = view.cards.get(view.selected) else {
        let text =
            if view.stale { "" } else { tr("  Aucune carte réseau.", "  No network card.") };
        target.render_widget(Paragraph::new(text), area);
        return;
    };
    let wide = area.width >= WIDE;
    let count = u16::try_from(view.cards.len()).unwrap_or(u16::MAX);
    // Lists get what they need, up to a third of the page.
    let wanted = if wide { count.max(8) } else { count }.saturating_add(2);
    let lists = wanted.min((area.height / 3).max(3));
    let graphs = area.height.saturating_sub(lists);
    let needed = if wide { MIN_GRAPH } else { 2 * MIN_GRAPH };
    if graphs < needed {
        draw_cards(target, area, view, clicks);
        return;
    }
    let [top, bottom] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(lists)]).areas(area);
    let half = [Constraint::Fill(1), Constraint::Fill(1)];
    let [left, right] =
        if wide { Layout::horizontal(half) } else { Layout::vertical(half) }.areas(top);
    let options = (view.unit, view.stale);
    graph::draw(target, left, &RECEIVED, &card.received, options);
    graph::draw(target, right, &SENT, &card.sent, options);
    if wide {
        let [left, right] = Layout::horizontal(half).areas(bottom);
        draw_cards(target, left, view, clicks);
        view.programs.draw_busiest(target, right, view.unit, clicks);
    } else {
        draw_cards(target, bottom, view, clicks);
    }
}

fn state(link: &Link) -> (&'static str, Style) {
    match link.state {
        State::Connected if link.loopback => (tr("cette machine", "this machine"), GOOD),
        State::Connected => ("", GOOD),
        State::NoSignal => (tr("sans signal", "no signal"), WARNING),
        State::Disabled => (tr("désactivée", "off"), DIM),
    }
}

fn draw_cards(target: &mut Frame, area: Rect, view: &View, clicks: &mut Clicks) {
    let corner = view.cards.get(view.selected).map_or_else(Line::default, |card| {
        let link = &card.link;
        let [received, sent] = [link.received, link.sent].map(|bytes| size(bytes as f64));
        Line::styled(format!("total ↓ {received}  ↑ {sent}"), DIM)
    });
    let inside = panel(target, area, title(tr("Cartes", "Cards")), corner);
    let width = usize::from(inside.width);
    let line = |i: usize| {
        let card = &view.cards[i];
        let selected = i == view.selected;
        let (text, dot) = state(&card.link);
        let old = |value: Option<f64>| value.filter(|_| !view.stale);
        let [received, sent] = [&card.received, &card.sent].map(|rates| old(rates.current()));
        let mut right = amount(received, sent, view.unit, width);
        if room(width, &right) >= 20 + SPARK {
            let both = |age| Some(card.received.at(age)? + card.sent.at(age)?);
            right.insert(0, sparkline(both, SPARK));
        }
        let room = room(width, &right);
        let name = shorten(&card.link.name, room.saturating_sub(4));
        let left = room.saturating_sub(6 + name.chars().count());
        let left = vec![
            marker(selected),
            Span::styled("● ", if view.stale { DIM } else { dot }),
            Span::styled(name, if selected { STRONG } else { Style::new() }),
            Span::styled(format!("  {}", shorten(text, left)), DIM),
        ];
        row(left, right, width, selected)
    };
    let what = (view.cards.len(), view.selected, tr("carte", "card"));
    list(target, inside, what, line, Target::Row, clicks);
}
