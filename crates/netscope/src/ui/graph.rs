//! The curve of one direction of a card, the present on the right.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::theme::{DIM, Way, panel};
use crate::lang::{tr, words};
use crate::text::{Unit, rate};
use crate::traffic::Rates;

/// Each character has two columns of four dots: two seconds.
const DOTS: usize = 4;
const LEFT: [u32; DOTS] = [0x40, 0x04, 0x02, 0x01];
const RIGHT: [u32; DOTS] = [0x80, 0x20, 0x10, 0x08];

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

/// In dots; at least one if there is any traffic.
fn height(rate: f64, scale: f64, full: usize) -> usize {
    if rate <= 0.0 { 0 } else { ((rate / scale * full as f64) as usize).clamp(1, full) }
}

fn age_text(seconds: usize) -> String {
    match seconds {
        0..120 => tr!("il y a {seconds} s", "{seconds} s ago"),
        _ => tr!("il y a {} min", "{} min ago", seconds / 60),
    }
}

pub fn draw(target: &mut Frame, area: Rect, way: &Way, rates: &Rates, (unit, stale): (Unit, bool)) {
    let show = |value: Option<f64>| value.map_or_else(|| "—".into(), |value| rate(value, unit));
    let columns = usize::from(area.width.saturating_sub(4));
    let seconds = 2 * columns;
    let maximum = rates.maximum(seconds);
    let scale = scale_for(maximum.unwrap_or(0.0), unit);
    let current = if stale { None } else { rates.current() };
    let name = Line::from(vec![
        Span::styled(format!("{} {}  ", way.arrow, words(way.title)), way.text),
        Span::styled(show(current), way.text),
    ]);
    let corner = Line::raw(tr!(
        "moy. {}  max. {}",
        "avg. {}  max. {}",
        show(rates.average(seconds)),
        show(maximum)
    ));
    let inside = panel(target, area, name, corner);
    // The last line is for the time.
    let rows = usize::from(inside.height).saturating_sub(1);
    let mut lines: Vec<Line> = (0..rows)
        .rev()
        .map(|row| {
            let shade = Style::new().fg(way.shades[row * way.shades.len() / rows]);
            Line::from_iter((0..columns).map(|column| {
                let mut dots = 0;
                let mut traffic = false;
                for (side, bits) in [LEFT, RIGHT].iter().enumerate() {
                    let age = (columns - 1 - column) * 2 + 1 - side;
                    let Some(rate) = rates.at(age) else { continue };
                    let level = height(rate, scale, rows * DOTS).saturating_sub(row * DOTS);
                    traffic |= level > 0;
                    // Measured, without traffic: not the same as not measured.
                    let level = if row == 0 { level.max(1) } else { level };
                    dots |= bits.iter().take(level).fold(0, |all, bit| all | bit);
                }
                let dots = char::from_u32(0x2800 + dots).unwrap_or(' ');
                Span::styled(String::from(dots), if traffic { shade } else { DIM })
            }))
        })
        .collect();
    let old = age_text(seconds);
    let scale = rate(scale, unit).replace(tr(",0", ".0"), "");
    let top = tr!("haut : {scale}", "top: {scale}");
    let now = tr("maintenant", "now");
    let used = old.chars().count() + top.chars().count() + now.len();
    lines.push(if used + 4 <= columns {
        let space = columns - used;
        let (before, after) = (" ".repeat(space / 2), " ".repeat(space - space / 2));
        Line::styled(format!("{old}{before}{top}{after}{now}"), DIM)
    } else {
        Line::styled(top, DIM)
    });
    target.render_widget(Paragraph::new(lines), inside);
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
        for (rate, dots) in [(0.0, 0), (1.0, 1), (5e5, 20), (2e6, 40)] {
            assert_eq!(height(rate, 1e6, 40), dots);
        }
    }
}
