//! The form that makes a new filter on traffic.

use netscope_proto::{Direction, Kind, Network, Rule, RuleError};
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::text::{Line, Span};

use super::theme::{ACTIVE_TAB, DIM, STRONG, WARNING};
use crate::service::describe_rule;

const MAX_TEXT: usize = 50;
const FIELDS: [&str; 5] = ["Sens", "Carte", "Adresse", "Protocole", "Port"];
const ADDRESS: usize = 2;
const PORT: usize = 4;
const PROTOCOLS: [(Option<Kind>, &str); 4] = [
    (None, "tous"),
    (Some(Kind::Tcp), "tcp"),
    (Some(Kind::Udp), "udp"),
    (Some(Kind::Ping), "ping"),
];

pub enum Outcome {
    Editing,
    Cancelled,
    Submitted(Rule),
}

pub struct Form {
    field: usize,
    leaving: bool,
    cards: Vec<String>,
    card: usize,
    address: String,
    protocol: usize,
    port: String,
    /// Why the last attempt failed.
    pub error: Option<String>,
}

fn step(position: usize, count: usize, forward: bool) -> usize {
    match count {
        0 => 0,
        _ if forward => (position + 1) % count,
        _ => (position + count - 1) % count,
    }
}

impl Form {
    /// `card` is the one to propose.
    pub fn new(cards: Vec<String>, card: Option<&str>) -> Self {
        let card = cards.iter().position(|name| Some(name.as_str()) == card).unwrap_or(0);
        Self {
            field: 0,
            leaving: false,
            cards,
            card,
            address: String::new(),
            protocol: 0,
            port: String::new(),
            error: None,
        }
    }

    pub fn handle(&mut self, key: KeyEvent) -> Outcome {
        self.error = None;
        match key.code {
            KeyCode::Esc => return Outcome::Cancelled,
            KeyCode::Enter => match self.rule() {
                Ok(rule) => return Outcome::Submitted(rule),
                Err(reason) => self.error = Some(reason.into()),
            },
            KeyCode::Down | KeyCode::Tab => self.field = step(self.field, FIELDS.len(), true),
            KeyCode::Up | KeyCode::BackTab => self.field = step(self.field, FIELDS.len(), false),
            KeyCode::Right | KeyCode::Char(' ') => self.change(true),
            KeyCode::Left => self.change(false),
            KeyCode::Backspace => {
                if let Some(text) = self.text() {
                    text.pop();
                }
            }
            KeyCode::Char(typed) if typed.is_ascii_graphic() => {
                if let Some(text) = self.text()
                    && text.len() < MAX_TEXT
                {
                    text.push(typed);
                }
            }
            _ => {}
        }
        Outcome::Editing
    }

    /// The text being typed, if this field is one.
    fn text(&mut self) -> Option<&mut String> {
        match self.field {
            ADDRESS => Some(&mut self.address),
            PORT => Some(&mut self.port),
            _ => None,
        }
    }

    fn change(&mut self, forward: bool) {
        match self.field {
            0 => self.leaving = !self.leaving,
            1 => self.card = step(self.card, self.cards.len(), forward),
            3 => self.protocol = step(self.protocol, PROTOCOLS.len(), forward),
            _ => {}
        }
    }

    fn rule(&self) -> Result<Rule, &'static str> {
        let network = match self.address.as_str() {
            "" => None,
            text => Some(text.parse::<Network>().map_err(|_| "adresse ou réseau incorrect")?),
        };
        let port = match self.port.as_str() {
            "" => None,
            text => Some(text.parse().map_err(|_| "port incorrect")?),
        };
        let rule = Rule::Traffic {
            direction: if self.leaving { Direction::Out } else { Direction::In },
            card: self.cards.get(self.card).ok_or("aucune carte réseau")?.clone(),
            network,
            protocol: PROTOCOLS[self.protocol].0,
            port,
        };
        rule.check().map_err(|error| match error {
            RuleError::BadPort => "un ping n'a pas de port, et le port 0 n'existe pas",
            RuleError::BadCard | RuleError::BadPath => "nom de carte incorrect",
        })?;
        Ok(rule)
    }

    pub fn lines(&self) -> Vec<Line<'static>> {
        let empty = |text: &str, meaning: &str| {
            if text.is_empty() { format!("({meaning})") } else { text.to_owned() }
        };
        let values = [
            if self.leaving { "ce qui part" } else { "ce qui arrive" }.to_owned(),
            self.cards.get(self.card).cloned().unwrap_or_default(),
            empty(&self.address, "toutes ; exemples : 192.0.2.7 ou 192.0.2.0/24"),
            PROTOCOLS[self.protocol].1.to_owned(),
            empty(&self.port, "tous"),
        ];
        let mut lines: Vec<Line> = FIELDS
            .iter()
            .zip(values)
            .enumerate()
            .map(|(i, (name, value))| {
                let current = i == self.field;
                let typed = matches!(i, ADDRESS | PORT);
                let value = match (current, typed) {
                    (true, true) => format!(" {value}▏"),
                    (true, false) => format!(" ‹ {value} › "),
                    (false, _) => format!(" {value} "),
                };
                Line::from(vec![
                    Span::styled(if current { "▸ " } else { "  " }, STRONG),
                    Span::styled(format!("{name:<11}"), DIM),
                    if current { Span::styled(value, ACTIVE_TAB) } else { Span::raw(value) },
                ])
            })
            .collect();
        lines.push(Line::default());
        lines.push(match (&self.error, self.rule()) {
            (Some(error), _) => Line::styled(format!("▲ {error}."), WARNING),
            (None, Ok(rule)) => {
                Line::from(vec![Span::styled("Bloquer ", DIM), Span::raw(describe_rule(&rule))])
            }
            (None, Err(reason)) => Line::styled(format!("… {reason}"), DIM),
        });
        if self.address.is_empty() && self.port.is_empty() && self.protocol == 0 {
            lines.push(Line::styled("▲ Sans précision, tout est coupé dans ce sens.", WARNING));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyModifiers;

    fn press(form: &mut Form, codes: &[KeyCode]) -> Outcome {
        let mut outcome = Outcome::Editing;
        for &code in codes {
            outcome = form.handle(KeyEvent::new(code, KeyModifiers::NONE));
        }
        outcome
    }

    fn write(form: &mut Form, text: &str) {
        text.chars().for_each(|typed| {
            press(form, &[KeyCode::Char(typed)]);
        });
    }

    #[test]
    fn keys_make_a_rule() {
        use KeyCode::{Down, Enter, Right};
        let mut form = Form::new(vec!["lan0".into(), "eno1".into()], Some("eno1"));
        press(&mut form, &[Right, Down, Down]);
        write(&mut form, "10.1.2.3/8");
        press(&mut form, &[Down, Right, Down]);
        write(&mut form, "22x");
        assert!(matches!(press(&mut form, &[Enter]), Outcome::Editing));
        assert_eq!(form.error.as_deref(), Some("port incorrect"));
        let Outcome::Submitted(rule) = press(&mut form, &[KeyCode::Backspace, Enter]) else {
            panic!("not submitted: {:?}", form.error);
        };
        let expected = Rule::Traffic {
            direction: Direction::Out,
            card: "eno1".into(),
            network: Some("10.0.0.0/8".parse().unwrap()),
            protocol: Some(Kind::Tcp),
            port: Some(22),
        };
        assert_eq!(rule, expected);
        assert!(matches!(press(&mut form, &[KeyCode::Esc]), Outcome::Cancelled));
    }

    #[test]
    fn without_a_card_nothing_is_submitted() {
        let mut form = Form::new(vec![], None);
        press(&mut form, &[KeyCode::Down, KeyCode::Right]);
        assert!(matches!(press(&mut form, &[KeyCode::Enter]), Outcome::Editing));
    }
}
