//! The past of the page tr("Programmes", "Programs"): who used the network, and how much.

use std::collections::HashSet;

use netscope_proto::{History, KEPT_DAYS, KEPT_HOURS, Past, Request, Rule, Usage};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::theme::{
    ACCENT, Clicks, DIM, RECEIVED, SENT, STRONG, Target, WARNING, columns, list, marker, panel,
    room, row, split, title,
};
use crate::lang::tr;
use crate::programs::Identity;
use crate::service::Failure;
use crate::text::{ago, escape, shorten, size};

const DAY: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Period {
    Day,
    Week,
    Month,
}

impl Period {
    /// Totals of each hour or day of the period, the present first.
    fn slots(self, usage: &Usage, now: u64) -> Vec<[u64; 2]> {
        match self {
            Self::Day => usage.last_hours(now, KEPT_HOURS),
            Self::Week => usage.last_days(now, 7),
            Self::Month => usage.last_days(now, KEPT_DAYS),
        }
    }

    fn seconds(self) -> u64 {
        match self {
            Self::Day => DAY,
            Self::Week => 7 * DAY,
            Self::Month => u64::from(KEPT_DAYS) * DAY,
        }
    }

    fn total(self, usage: &Usage, now: u64) -> [u64; 2] {
        self.slots(usage, now)
            .iter()
            .fold([0; 2], |sum, slot| [0, 1].map(|i| sum[i].saturating_add(slot[i])))
    }
}

/// Name, file and kind of owner.
type Key = (String, Option<String>, bool);

fn key(past: &Past) -> Key {
    (past.name.clone(), past.file.clone(), past.system)
}

#[derive(Default)]
pub struct View {
    last: Option<Result<History, Failure>>,
    new: HashSet<Identity>,
    selected: Option<Key>,
}

/// The first day everything is new: this would tell nothing.
fn is_new(past: &Past, history: &History) -> bool {
    past.first > history.since + DAY && past.first + DAY > history.now
}

impl View {
    pub fn receive(&mut self, result: Result<History, Failure>) {
        self.new = result.as_ref().map_or_else(
            |_| HashSet::new(),
            |history| {
                let new = history.programs.iter().filter(|past| is_new(past, history));
                new.map(Identity::of_past).collect()
            },
        );
        self.last = Some(result);
    }

    /// First seen in the last 24 hours.
    pub fn new_programs(&self) -> &HashSet<Identity> {
        &self.new
    }

    /// Those that used the network in this period, the largest total first.
    fn programs(&self, period: Period) -> Vec<(&Past, [u64; 2])> {
        let Some(Ok(history)) = &self.last else { return Vec::new() };
        let totals =
            history.programs.iter().map(|past| (past, period.total(&past.usage, history.now)));
        let mut programs: Vec<_> = totals.filter(|(_, total)| *total != [0; 2]).collect();
        programs.sort_by_key(|(past, total)| {
            (std::cmp::Reverse(total[0].saturating_add(total[1])), &past.name, &past.file)
        });
        programs
    }

    fn position(&self, programs: &[(&Past, [u64; 2])]) -> usize {
        let selected = |past: &Past| {
            self.selected.as_ref().is_some_and(|(name, file, system)| {
                *name == past.name && *file == past.file && *system == past.system
            })
        };
        programs.iter().position(|(past, _)| selected(past)).unwrap_or(0)
    }

    pub fn select(&mut self, period: Period, down: bool) {
        let position = self.position(&self.programs(period));
        self.pick(period, if down { position + 1 } else { position.saturating_sub(1) });
    }

    pub fn pick(&mut self, period: Period, wanted: usize) {
        let chosen = self.programs(period).get(wanted).map(|(past, _)| key(past));
        self.selected = chosen.or(self.selected.take());
    }

    pub fn block(&self, period: Period) -> Result<Request, &'static str> {
        let programs = self.programs(period);
        let (past, _) = programs
            .get(self.position(&programs))
            .ok_or(tr("aucun programme à bloquer", "no program to block"))?;
        match &past.file {
            Some(path) if path.starts_with('/') => {
                Ok(Request::Add { rule: Rule::Program { path: path.clone() } })
            }
            _ => Err(tr(
                "fichier inconnu : ce programme ne peut pas être bloqué",
                "unknown file: this program cannot be blocked",
            )),
        }
    }

    pub fn draw(&self, target: &mut Frame, area: Rect, period: Period, clicks: &mut Clicks) {
        let history = match &self.last {
            Some(Ok(history)) => history,
            other => {
                let line = match other {
                    Some(Err(failure)) => Line::styled(format!("▲ {failure}."), WARNING),
                    _ => Line::styled(tr("Lecture…", "Reading…"), DIM),
                };
                let place = Rect { height: area.height.min(5), ..area };
                let inside =
                    panel(target, place, title(tr("Programmes", "Programs")), Line::default());
                target.render_widget(Paragraph::new(line).wrap(Wrap { trim: true }), inside);
                return;
            }
        };
        let programs = self.programs(period);
        let selected = self.position(&programs);
        let notes = notes(history, period);
        let lines = programs.len().max(1) + notes.len() + 2;
        let (top, side) = split(area, u16::try_from(lines).unwrap_or(u16::MAX), 10);
        let plural = if programs.len() > 1 { "s" } else { "" };
        let count = tr!("{} programme{plural}", "{} program{plural}", programs.len());
        let inside =
            panel(target, top, title(tr("Historique", "History")), Line::styled(count, DIM));
        let height = u16::try_from(notes.len()).unwrap_or(u16::MAX);
        let [rows, below] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(height)]).areas(inside);
        target.render_widget(Paragraph::new(notes), below);
        if programs.is_empty() {
            target.render_widget(
                Line::styled(tr("Rien dans cette période.", "Nothing in this period."), DIM),
                rows,
            );
            return;
        }
        let line = |i: usize| {
            let (past, total) = programs[i];
            program_line(past, total, is_new(past, history), i == selected, rows.width.into())
        };
        let what = (programs.len(), selected, tr("programme", "program"));
        list(target, rows, what, line, Target::Row, clicks);
        if let (Some(side), Some((past, total))) = (side, programs.get(selected)) {
            draw_details(target, side, past, *total, (period, history.now));
        }
    }
}

fn notes(history: &History, period: Period) -> Vec<Line<'static>> {
    let mut notes = Vec::new();
    let others = period.total(&history.others, history.now);
    if others != [0; 2] {
        let [received, sent] = others.map(|bytes| size(bytes as f64));
        let text = tr!(
            "▲ Liste pleine : ↓ {received} ↑ {sent} d'autres programmes",
            "▲ List full: ↓ {received} ↑ {sent} of other programs"
        );
        notes.push(Line::styled(text, WARNING));
    }
    if history.partial {
        notes.push(Line::styled(
            tr(
                "▲ Historique incomplet : trop d'échanges à suivre",
                "▲ History incomplete: too much traffic to follow",
            ),
            WARNING,
        ));
    }
    if history.unsaved {
        let text = tr(
            "▲ Historique non enregistré : perdu à l'arrêt du service",
            "▲ History not saved: lost when the service stops",
        );
        notes.push(Line::styled(text, WARNING));
    }
    let age = history.now.saturating_sub(history.since);
    // Else the list would look like the whole period.
    if age < period.seconds() {
        notes.push(Line::styled(tr!("Enregistré depuis {}.", "Recorded for {}.", ago(age)), DIM));
    }
    notes
}

/// Both totals of a row.
fn totals([received, sent]: [u64; 2], width: usize) -> Vec<Span<'static>> {
    let shown = (width.saturating_sub(14) / 11).min(2);
    let both = [(&RECEIVED, received), (&SENT, sent)].into_iter().take(shown);
    both.map(|(way, bytes)| {
        let style = if bytes > 0 { way.text } else { DIM };
        let text = if bytes > 0 { size(bytes as f64) } else { "0".into() };
        Span::styled(format!("  {} {text:>7}", way.arrow), style)
    })
    .collect()
}

fn program_line(
    past: &Past,
    total: [u64; 2],
    new: bool,
    selected: bool,
    width: usize,
) -> Line<'static> {
    let identity = Identity::of_past(past);
    let right = totals(total, width);
    let owner = identity.owner_text();
    let tag = if new { tr("  nouveau", "  new") } else { "" };
    let taken = 2 + owner.chars().count() + tag.len();
    let label = shorten(&identity.label(), room(width, &right).saturating_sub(taken));
    let left = vec![
        marker(selected),
        Span::styled(label, if selected { STRONG } else { Style::new() }),
        Span::styled(owner, DIM),
        Span::styled(tag, WARNING),
    ];
    row(left, right, width, selected)
}

fn draw_details(
    target: &mut Frame,
    area: Rect,
    past: &Past,
    total: [u64; 2],
    (period, now): (Period, u64),
) {
    let name = shorten(&Identity::of_past(past).label(), usize::from(area.width) / 2);
    let inside = panel(target, area, Line::styled(name, ACCENT), Line::default());
    let width = usize::from(inside.width);
    let fact = |name: &str, text: String| {
        let text = shorten(&text, width.saturating_sub(9));
        Line::from(vec![Span::styled(format!("{name:<9}"), DIM), Span::raw(text)])
    };
    let file = past
        .file
        .as_ref()
        .map_or_else(|| tr("aucun", "none").into(), |file| escape(file.as_bytes()));
    let [received, sent] = total.map(|bytes| size(bytes as f64));
    let slots: Vec<f64> = period
        .slots(&past.usage, now)
        .iter()
        .map(|slot| slot[0].saturating_add(slot[1]) as f64)
        .collect();
    let (each, oldest) = match period {
        Period::Day => (tr("une heure", "an hour"), tr("il y a 24 h", "24 h ago")),
        Period::Week => (tr("un jour", "a day"), tr("il y a 7 jours", "7 days ago")),
        Period::Month => (tr("un jour", "a day"), tr("il y a 30 jours", "30 days ago")),
    };
    let highest = slots.iter().copied().fold(0.0, f64::max);
    let [first, last] = [past.first, past.last].map(|time| ago(now.saturating_sub(time)));
    let facts = vec![
        fact(tr("Fichier", "File"), file),
        fact(
            tr("Vu", "Seen"),
            tr!(
                "première fois il y a {first}, dernière il y a {last}",
                "first {first} ago, last {last} ago"
            ),
        ),
        fact(tr("Échangé", "Traffic"), format!("↓ {received}  ↑ {sent}")),
        fact(tr("Au plus", "Highest"), tr!("{} en {each}", "{} in {each}", size(highest))),
        Line::default(),
    ];
    let [top, chart, axis] =
        Layout::vertical([Constraint::Length(5), Constraint::Min(0), Constraint::Length(1)])
            .areas(inside);
    target.render_widget(Paragraph::new(facts), top);
    let chart = Rect { height: chart.height.min(8), ..chart };
    let used = columns(target, chart, &slots);
    let axis = Rect { y: chart.bottom(), height: axis.height, ..axis }.intersection(inside);
    let now = tr("maintenant", "now");
    let space = used.saturating_sub(oldest.chars().count() + now.len());
    if chart.height > 0 && space > 0 {
        let text = format!("{oldest}{}{now}", " ".repeat(space));
        target.render_widget(Line::styled(text, DIM), axis);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const NOW: u64 = 20_000 * DAY;

    /// One new program, the others older; they used the network each hour.
    pub fn with(count: u32) -> View {
        let programs = (0..count).map(|i| {
            let mut usage = Usage::default();
            for hour in 0..24 {
                usage.add(NOW - hour * 3600, [u64::from(count - i) * 1_000_000 * hour, 7_000]);
            }
            let first = if i == 0 { NOW - 3600 } else { NOW - 10 * DAY };
            Past {
                name: format!("prog\x1b{i:02}"),
                file: (i != 1).then(|| format!("/usr/bin/prog{i:02}")),
                system: i == 2,
                first,
                last: NOW - 60,
                usage,
            }
        });
        let history = History {
            since: NOW - 20 * DAY,
            now: NOW,
            programs: programs.collect(),
            partial: count > 10,
            ..History::default()
        };
        let mut view = View::default();
        view.receive(Ok(history));
        view
    }

    #[test]
    fn a_program_is_new_for_a_day_but_not_when_everything_is() {
        let view = with(3);
        let names: Vec<&str> = view.new_programs().iter().map(|new| new.name.as_str()).collect();
        assert_eq!(names, ["prog\\x1b00"]);
        let Some(Ok(mut history)) = view.last else { panic!() };
        history.since = NOW - 2 * 3600;
        let mut view = View::default();
        view.receive(Ok(history));
        assert!(view.new_programs().is_empty());
    }

    #[test]
    fn the_largest_total_is_first_and_only_a_path_can_be_blocked() {
        let mut view = with(3);
        assert_eq!(view.programs(Period::Day)[0].1, [3_000_000 * 276, 24 * 7_000]);
        assert!(view.block(Period::Day).is_ok());
        view.select(Period::Day, true);
        assert!(view.block(Period::Day).is_err());
    }
}
