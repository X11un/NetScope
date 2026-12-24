//! Filters of frames, written as in Wireshark: the usual fields, with the same
//! names. What a filter cannot say is refused, never guessed.

use std::net::IpAddr;

use netscope_proto::{Frame, Network};

use crate::decode::{Application, Summary};
use crate::lang::{Words, tr};
use crate::names::Names;

/// Longest filter. It also bounds how deep parentheses can go.
pub const MAX_FILTER: usize = 200;

/// Which end of an exchange. In the order of `[from, to]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Any,
    From,
    To,
}

impl End {
    fn of<T: Copy>(self, ends: [T; 2]) -> Vec<T> {
        match self {
            Self::Any => ends.to_vec(),
            Self::From => vec![ends[0]],
            Self::To => vec![ends[1]],
        }
    }
}

const TCP: u8 = 6;
const UDP: u8 = 17;
const QUIC: u16 = 443;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Address(End),
    Hardware(End),
    /// Of one protocol, or of both.
    Port(Option<u8>, End),
    Length,
    /// Without the headers.
    TcpLength,
    /// One bit of the TCP header.
    Flag(u8),
    DnsName,
    /// Names of the addresses, from the option.
    Host(End),
    /// The bytes of the frame.
    Bytes,
}

/// What a word alone means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Everything,
    Arp,
    V4,
    V6,
    Transport(&'static [u8]),
    Dns,
    Application(Application),
    Quic,
    Flag(u8),
    Outgoing(bool),
}

const FIELDS: [(&str, Field); 29] = [
    ("ip.addr", Field::Address(End::Any)),
    ("ip.src", Field::Address(End::From)),
    ("ip.dst", Field::Address(End::To)),
    ("ipv6.addr", Field::Address(End::Any)),
    ("ipv6.src", Field::Address(End::From)),
    ("ipv6.dst", Field::Address(End::To)),
    ("eth.addr", Field::Hardware(End::Any)),
    ("eth.src", Field::Hardware(End::From)),
    ("eth.dst", Field::Hardware(End::To)),
    ("port", Field::Port(None, End::Any)),
    ("tcp.port", Field::Port(Some(TCP), End::Any)),
    ("tcp.srcport", Field::Port(Some(TCP), End::From)),
    ("tcp.dstport", Field::Port(Some(TCP), End::To)),
    ("udp.port", Field::Port(Some(UDP), End::Any)),
    ("udp.srcport", Field::Port(Some(UDP), End::From)),
    ("udp.dstport", Field::Port(Some(UDP), End::To)),
    ("frame.len", Field::Length),
    ("tcp.len", Field::TcpLength),
    ("tcp.flags.fin", Field::Flag(1)),
    ("tcp.flags.syn", Field::Flag(2)),
    ("tcp.flags.reset", Field::Flag(4)),
    ("tcp.flags.push", Field::Flag(8)),
    ("tcp.flags.ack", Field::Flag(16)),
    ("tcp.flags.urg", Field::Flag(32)),
    ("dns.qry.name", Field::DnsName),
    ("ip.host", Field::Host(End::Any)),
    ("ip.src_host", Field::Host(End::From)),
    ("ip.dst_host", Field::Host(End::To)),
    ("frame", Field::Bytes),
];

const KINDS: [(&str, Kind); 20] = [
    ("eth", Kind::Everything),
    ("arp", Kind::Arp),
    ("ip", Kind::V4),
    ("ipv6", Kind::V6),
    ("tcp", Kind::Transport(&[TCP])),
    ("udp", Kind::Transport(&[UDP])),
    ("icmp", Kind::Transport(&[1, 58])),
    ("icmpv6", Kind::Transport(&[58])),
    ("igmp", Kind::Transport(&[2])),
    ("dns", Kind::Dns),
    ("tls", Kind::Application(Application::Tls)),
    ("http", Kind::Application(Application::Http)),
    ("quic", Kind::Quic),
    ("syn", Kind::Flag(2)),
    ("fin", Kind::Flag(1)),
    ("rst", Kind::Flag(4)),
    ("sortant", Kind::Outgoing(true)),
    ("out", Kind::Outgoing(true)),
    ("entrant", Kind::Outgoing(false)),
    ("in", Kind::Outgoing(false)),
];

/// The guide: a group, a filter ready to use, and what it keeps.
pub const GUIDE: [(Words, Words, Words); 26] = [
    (
        ("Protocole", "Protocol"),
        ("dns", "dns"),
        ("ou tcp udp icmp arp ipv6…", "or tcp udp icmp arp ipv6…"),
    ),
    (("", ""), ("tls", "tls"), ("chiffré ; http : en clair", "encrypted; http: in clear")),
    (("", ""), ("quic", "quic"), ("UDP 443, le web récent", "UDP 443, the recent web")),
    (
        ("Adresse", "Address"),
        ("ip.addr == 192.168.1.254", "ip.addr == 192.168.1.254"),
        ("d'un côté ou de l'autre", "on one side or the other"),
    ),
    (
        ("", ""),
        ("ip.src == 192.168.1.0/24", "ip.src == 192.168.1.0/24"),
        ("qui envoie, tout un réseau", "the sender, a whole network"),
    ),
    (("", ""), ("ip.dst == 1.1.1.1", "ip.dst == 1.1.1.1"), ("qui reçoit", "the receiver")),
    (
        ("", ""),
        ("ip.host contains \"google\"", "ip.host contains \"google\""),
        ("option Noms des sites", "option Names of sites"),
    ),
    (
        ("", ""),
        ("eth.addr == 02:00:00:00:00:01", "eth.addr == 02:00:00:00:00:01"),
        ("adresse de la carte", "address of the card"),
    ),
    (
        ("Port", "Port"),
        ("tcp.port == 443", "tcp.port == 443"),
        ("ou udp.port, ou port", "or udp.port, or port"),
    ),
    (
        ("", ""),
        ("udp.dstport == 53", "udp.dstport == 53"),
        ("celui qui reçoit ; srcport", "of the receiver; srcport"),
    ),
    (
        ("", ""),
        ("port in {80, 443, 8000..8100}", "port in {80, 443, 8000..8100}"),
        ("un de ceux-là", "one of these"),
    ),
    (
        ("Contenu", "Content"),
        ("dns.qry.name contains \"google\"", "dns.qry.name contains \"google\""),
        ("nom demandé au DNS", "name asked to the DNS"),
    ),
    (
        ("", ""),
        ("frame contains \"GET \"", "frame contains \"GET \""),
        ("dans les octets", "in the bytes"),
    ),
    (
        ("", ""),
        ("\"réponse\"", "\"answer\""),
        ("dans le texte de la ligne", "in the text of the row"),
    ),
    (("", ""), ("frame.len > 1000", "frame.len > 1000"), ("taille en octets", "size in bytes")),
    (
        ("", ""),
        ("tcp.flags.syn == 1", "tcp.flags.syn == 1"),
        ("début de connexion ; ou syn", "start of connection; or syn"),
    ),
    (
        ("", ""),
        ("tcp.flags.reset == 1", "tcp.flags.reset == 1"),
        ("connexion refusée ; ou rst", "connection refused; or rst"),
    ),
    (("Sens", "Way"), ("sortant", "out"), ("ou entrant", "or in")),
    (
        ("Assembler", "Combine"),
        ("tcp and sortant", "tcp and out"),
        ("les deux ; aussi &&", "both; also &&"),
    ),
    (("", ""), ("dns or arp", "dns or arp"), ("l'un ou l'autre ; aussi ||", "either; also ||")),
    (("", ""), ("not arp", "not arp"), ("tout sauf ; aussi !", "all but; also !")),
    (
        ("", ""),
        ("(dns or arp) and entrant", "(dns or arp) and in"),
        ("sans (), and passe avant or", "without (), and binds first"),
    ),
    (
        ("Comparer", "Compare"),
        ("ip.addr != 192.168.1.254", "ip.addr != 192.168.1.254"),
        ("aucun des deux côtés", "neither side"),
    ),
    (
        ("", ""),
        ("tcp.len >= 1", "tcp.len >= 1"),
        ("avec du contenu ; > < <=", "with content; > < <="),
    ),
    (
        ("Raccourci", "Shortcut"),
        ("192.168.1.254", "192.168.1.254"),
        ("pour ip.addr == …", "for ip.addr == …"),
    ),
    (("", ""), (":443", ":443"), ("pour port == 443", "for port == 443")),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operator {
    Equal,
    Different,
    Less,
    LessOrEqual,
    More,
    MoreOrEqual,
    Contains,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Network(Network),
    Hardware([u8; 6]),
    /// Both ends included.
    Range(u32, u32),
    /// In lower case, except for `Field::Bytes`.
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    All(Vec<Node>),
    One(Vec<Node>),
    Not(Box<Node>),
    Kind(Kind),
    /// True if one value fits.
    Compare(Field, Operator, Vec<Value>),
    /// In the row that is shown, in lower case.
    Row(String),
}

/// The text, and what it means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub text: String,
    root: Node,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Symbol(&'static str),
}

const SYMBOLS: [&str; 15] =
    ["==", "!=", ">=", "<=", "&&", "||", "(", ")", "{", "}", ",", ">", "<", "!", "="];

fn tokens(text: &str) -> Result<Vec<Token>, String> {
    let mut found = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        if first == '"' {
            let (inside, after) = rest[1..]
                .split_once('"')
                .ok_or(tr("il manque un \" à la fin", "a \" is missing at the end"))?;
            found.push(Token::Quoted(inside.to_owned()));
            rest = after;
        } else if let Some(symbol) = SYMBOLS.iter().find(|symbol| rest.starts_with(**symbol)) {
            found.push(Token::Symbol(symbol));
            rest = &rest[symbol.len()..];
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || "()!=<>&|\"{},".contains(c))
                .filter(|&end| end > 0)
                .unwrap_or(if "&|".contains(first) { 1 } else { rest.len() });
            found.push(Token::Word(rest[..end].to_owned()));
            rest = &rest[end..];
        }
        rest = rest.trim_start();
    }
    Ok(found)
}

struct Parser {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
}

impl Parser {
    /// Takes the next token if it is one of these words or symbols.
    fn take(&mut self, wanted: &[&str]) -> bool {
        self.tokens
            .next_if(|token| match token {
                Token::Word(word) => wanted.iter().any(|name| word.eq_ignore_ascii_case(name)),
                Token::Symbol(symbol) => wanted.contains(symbol),
                Token::Quoted(_) => false,
            })
            .is_some()
    }

    fn one(&mut self) -> Result<Node, String> {
        let mut nodes = vec![self.all()?];
        while self.take(&["or", "||"]) {
            nodes.push(self.all()?);
        }
        Ok(if nodes.len() == 1 { nodes.remove(0) } else { Node::One(nodes) })
    }

    fn all(&mut self) -> Result<Node, String> {
        let mut nodes = vec![self.single()?];
        while self.take(&["and", "&&"]) {
            nodes.push(self.single()?);
        }
        Ok(if nodes.len() == 1 { nodes.remove(0) } else { Node::All(nodes) })
    }

    fn single(&mut self) -> Result<Node, String> {
        if self.take(&["not", "!"]) {
            return Ok(Node::Not(Box::new(self.single()?)));
        }
        if self.take(&["("]) {
            let node = self.one()?;
            return if self.take(&[")"]) {
                Ok(node)
            } else {
                Err(tr("il manque une )", "a ) is missing").into())
            };
        }
        match self.tokens.next() {
            Some(Token::Quoted(text)) if !text.is_empty() => Ok(Node::Row(text.to_lowercase())),
            Some(Token::Word(word)) => self.word(&word),
            Some(token) => Err(tr!("{} n'est pas à sa place", "{} is out of place", told(&token))),
            None => Err(tr("il manque la suite", "something is missing after that").into()),
        }
    }

    fn word(&mut self, word: &str) -> Result<Node, String> {
        let name = word.to_ascii_lowercase();
        if let Some((_, field)) = FIELDS.iter().find(|(known, _)| *known == name) {
            return self.comparison(&name, *field);
        }
        if let Some((_, kind)) = KINDS.iter().find(|(known, _)| *known == name) {
            return Ok(Node::Kind(*kind));
        }
        let field = if word.starts_with(':') && !word.starts_with("::") {
            Field::Port(None, End::Any)
        } else {
            Field::Address(End::Any)
        };
        let text = if matches!(field, Field::Port(..)) { &word[1..] } else { word };
        value(field, &Token::Word(text.into()))
            .map(|value| Node::Compare(field, Operator::Equal, vec![value]))
            .map_err(|_| {
                tr!(
                    "mot inconnu : {word} ; pour chercher un texte : \"{word}\"",
                    "unknown word: {word}; to look for a text: \"{word}\""
                )
            })
    }

    fn comparison(&mut self, name: &str, field: Field) -> Result<Node, String> {
        const OPERATORS: [(&[&str], Operator); 7] = [
            (&["==", "=", "eq"], Operator::Equal),
            (&["!=", "ne"], Operator::Different),
            (&["<", "lt"], Operator::Less),
            (&["<=", "le"], Operator::LessOrEqual),
            (&[">", "gt"], Operator::More),
            (&[">=", "ge"], Operator::MoreOrEqual),
            (&["contains"], Operator::Contains),
        ];
        if self.take(&["in"]) {
            return Ok(Node::Compare(field, Operator::Equal, self.set(field)?));
        }
        let found = OPERATORS.iter().find(|(names, _)| self.take(names));
        let Some((names, operator)) = found else {
            return Err(tr!(
                "{name} attend une comparaison : {}",
                "{name} needs a comparison: {}",
                example(field)
            ));
        };
        let possible = match field {
            Field::Bytes => *operator == Operator::Contains,
            Field::DnsName | Field::Host(_) => {
                matches!(operator, Operator::Equal | Operator::Different | Operator::Contains)
            }
            Field::Address(_) | Field::Hardware(_) => {
                matches!(operator, Operator::Equal | Operator::Different)
            }
            _ => *operator != Operator::Contains,
        };
        if !possible {
            return Err(tr!(
                "{} ne va pas avec {name} : {}",
                "{} does not go with {name}: {}",
                names[0],
                example(field)
            ));
        }
        let token = self.tokens.next().ok_or(tr("il manque la valeur", "the value is missing"))?;
        Ok(Node::Compare(field, *operator, vec![value(field, &token)?]))
    }

    /// "{80, 443, 8000..8100}", with or without commas.
    fn set(&mut self, field: Field) -> Result<Vec<Value>, String> {
        if field == Field::Bytes {
            return Err(tr!(
                "in ne va pas avec frame : {}",
                "in does not go with frame: {}",
                example(field)
            ));
        }
        if !self.take(&["{"]) {
            return Err(tr("in attend une liste : {80, 443}", "in needs a list: {80, 443}").into());
        }
        let mut values = Vec::new();
        while !self.take(&["}"]) {
            if self.take(&[","]) {
                continue;
            }
            let token = self.tokens.next().ok_or(tr("il manque une }", "a } is missing"))?;
            let range = match &token {
                Token::Word(word) => word.split_once(".."),
                _ => None,
            };
            values.push(match range {
                Some((low, high)) => {
                    let ends = [low, high].map(|end| value(field, &Token::Word(end.into())));
                    match ends {
                        [Ok(Value::Range(low, _)), Ok(Value::Range(high, _))] if low <= high => {
                            Value::Range(low, high)
                        }
                        _ => {
                            return Err(tr!(
                                "intervalle incorrect : {}",
                                "wrong range: {}",
                                told(&token)
                            ));
                        }
                    }
                }
                None => value(field, &token)?,
            });
        }
        if values.is_empty() {
            Err(tr("la liste est vide", "the list is empty").into())
        } else {
            Ok(values)
        }
    }
}

fn told(token: &Token) -> String {
    match token {
        Token::Word(text) => text.clone(),
        Token::Quoted(text) => format!("\"{text}\""),
        Token::Symbol(symbol) => (*symbol).into(),
    }
}

fn example(field: Field) -> &'static str {
    match field {
        Field::Address(_) => "== 192.168.1.1",
        Field::Hardware(_) => "== 02:00:00:00:00:01",
        Field::Port(..) => "== 443",
        Field::Length | Field::TcpLength => "> 1000",
        Field::Flag(_) => "== 1",
        Field::DnsName | Field::Host(_) => "contains \"google\"",
        Field::Bytes => "contains \"GET\"",
    }
}

fn number(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

fn hardware(text: &str) -> Option<[u8; 6]> {
    let mut parts = text.split([':', '-']);
    let mut address = [0; 6];
    for byte in &mut address {
        let part = parts.next().filter(|part| part.len() == 2)?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(address)
}

fn value(field: Field, token: &Token) -> Result<Value, String> {
    let (Token::Word(text) | Token::Quoted(text)) = token else {
        return Err(tr!("{} n'est pas une valeur", "{} is not a value", told(token)));
    };
    let found = match field {
        Field::Address(_) => text.parse().ok().map(Value::Network),
        Field::Hardware(_) => hardware(text).map(Value::Hardware),
        Field::Bytes => (!text.is_empty()).then(|| Value::Text(text.clone())),
        Field::DnsName | Field::Host(_) => {
            (!text.is_empty()).then(|| Value::Text(text.to_lowercase()))
        }
        Field::Flag(_) => match text.to_ascii_lowercase().as_str() {
            "1" | "true" => Some(Value::Range(1, 1)),
            "0" | "false" => Some(Value::Range(0, 0)),
            _ => None,
        },
        Field::Port(..) => number(text).filter(|&n| n <= 65535).map(|n| Value::Range(n, n)),
        Field::Length | Field::TcpLength => number(text).map(|n| Value::Range(n, n)),
    };
    let what = match field {
        Field::Address(_) => tr("une adresse", "an address"),
        Field::Hardware(_) => tr("une adresse de carte", "the address of a card"),
        Field::Port(..) => tr("un port", "a port"),
        Field::Flag(_) => tr("0 ou 1", "0 or 1"),
        Field::DnsName | Field::Host(_) | Field::Bytes => tr("un texte", "a text"),
        Field::Length | Field::TcpLength => tr("un nombre", "a number"),
    };
    found.ok_or_else(|| tr!("{} n'est pas {what}", "{} is not {what}", told(token)))
}

/// None accepts everything.
pub fn parse(text: &str) -> Result<Option<Filter>, String> {
    let text = text.trim();
    let tokens = tokens(text)?;
    if tokens.is_empty() {
        return Ok(None);
    }
    let mut parser = Parser { tokens: tokens.into_iter().peekable() };
    let root = parser.one()?;
    match parser.tokens.next() {
        None => Ok(Some(Filter { text: text.to_owned(), root })),
        Some(Token::Symbol(")")) => Err(tr("une ) de trop", "one ) too many").into()),
        Some(token) => Err(tr!(
            "avant {}, il manque and ou or",
            "before {}, and or or is missing",
            told(&token)
        )),
    }
}

/// Both filters at once. What has an "or" keeps its meaning.
pub fn add(before: &str, more: &str) -> String {
    let before = before.trim();
    let joined = match parse(before) {
        Ok(None) => return more.to_owned(),
        Ok(Some(Filter { root: Node::One(_), .. })) => format!("({before}) and "),
        Ok(Some(_)) => format!("{before} and "),
        // Not finished: "tcp and".
        Err(_) => format!("{before} "),
    };
    match parse(more) {
        Ok(Some(Filter { root: Node::One(_), .. })) => format!("{joined}({more})"),
        _ => joined + more,
    }
}

/// The last word being typed, and those that start like it.
pub fn completions(text: &str) -> (&str, Vec<&'static str>) {
    let start = text
        .rfind(|c: char| c.is_whitespace() || "()!=<>&|\"{},".contains(c))
        .map_or(0, |at| at + text[at..].chars().next().map_or(1, char::len_utf8));
    let word = &text[start..];
    // Inside quotes, or nothing typed yet.
    if word.is_empty() || text.matches('"').count() % 2 == 1 {
        return (word, Vec::new());
    }
    let names = FIELDS.iter().map(|(name, _)| *name).chain(KINDS.iter().map(|(name, _)| *name));
    let lower = word.to_ascii_lowercase();
    let mut found: Vec<_> =
        names.filter(|name| name.starts_with(&lower) && *name != lower).collect();
    found.sort_unstable();
    (word, found)
}

/// Whether what is seen fits. "Different" means that nothing seen is equal, as
/// in Wireshark.
fn judge<T>(seen: &[T], operator: Operator, fits: impl Fn(&T) -> bool) -> bool {
    let found = seen.iter().any(fits);
    if operator == Operator::Different { !seen.is_empty() && !found } else { found }
}

fn compare(
    field: Field,
    operator: Operator,
    values: &[Value],
    frame: &Frame,
    told: &Summary,
    names: &Names,
) -> bool {
    let facts = &told.facts;
    let numbers = |seen: &[u32]| {
        judge(seen, operator, |&seen| {
            values.iter().any(|value| {
                let Value::Range(low, high) = *value else { return false };
                match operator {
                    Operator::Less => seen < low,
                    Operator::LessOrEqual => seen <= low,
                    Operator::More => seen > low,
                    Operator::MoreOrEqual => seen >= low,
                    _ => (low..=high).contains(&seen),
                }
            })
        })
    };
    let text = |seen: &[String]| {
        judge(seen, operator, |seen| {
            values.iter().any(|value| match value {
                Value::Text(text) if operator == Operator::Contains => seen.contains(text.as_str()),
                Value::Text(text) => seen == text,
                _ => false,
            })
        })
    };
    match field {
        Field::Address(end) => {
            let seen = facts.addresses.map(|ends| end.of(ends)).unwrap_or_default();
            judge(&seen, operator, |&address: &IpAddr| {
                let bits = if address.is_ipv4() { 32 } else { 128 };
                Network::new(address, bits).is_ok_and(|address| {
                    values
                        .iter()
                        .any(|value| matches!(value, Value::Network(n) if n.contains(&address)))
                })
            })
        }
        Field::Hardware(end) => {
            let seen = facts.hardware.map(|ends| end.of(ends)).unwrap_or_default();
            judge(&seen, operator, |seen| values.contains(&Value::Hardware(*seen)))
        }
        Field::Port(protocol, end) => match facts.ports {
            Some(ports) if protocol.is_none() || protocol == facts.transport => {
                numbers(&end.of(ports.map(u32::from)))
            }
            _ => false,
        },
        Field::Length => numbers(&[frame.length]),
        Field::TcpLength => numbers(facts.content.as_slice()),
        Field::Flag(bit) => {
            let flag = facts.flags.map(|flags| u32::from(flags & bit != 0));
            numbers(flag.as_slice())
        }
        Field::DnsName => text(facts.question.as_slice()),
        Field::Host(end) => {
            let ends = facts.addresses.map(|ends| end.of(ends)).unwrap_or_default();
            text(&ends.into_iter().flat_map(|end| names.all(end)).cloned().collect::<Vec<_>>())
        }
        Field::Bytes => values.iter().any(|value| {
            let Value::Text(text) = value else { return false };
            frame.bytes.windows(text.len()).any(|bytes| bytes == text.as_bytes())
        }),
    }
}

fn is(kind: Kind, frame: &Frame, told: &Summary) -> bool {
    let facts = &told.facts;
    match kind {
        Kind::Everything => true,
        Kind::Arp => told.protocol == "ARP",
        Kind::V4 | Kind::V6 => {
            facts.is_ip && facts.addresses.is_some_and(|[a, _]| a.is_ipv4() == (kind == Kind::V4))
        }
        Kind::Transport(numbers) => facts.transport.is_some_and(|n| numbers.contains(&n)),
        Kind::Dns => told.protocol == "DNS",
        Kind::Application(wanted) => facts.application == Some(wanted),
        Kind::Quic => {
            facts.transport == Some(UDP) && facts.ports.is_some_and(|ports| ports.contains(&QUIC))
        }
        Kind::Flag(bit) => facts.flags.is_some_and(|flags| flags & bit != 0),
        Kind::Outgoing(outgoing) => frame.outgoing == outgoing,
    }
}

impl Node {
    fn accepts(&self, frame: &Frame, told: &Summary, names: &Names) -> bool {
        match self {
            Self::All(nodes) => nodes.iter().all(|node| node.accepts(frame, told, names)),
            Self::One(nodes) => nodes.iter().any(|node| node.accepts(frame, told, names)),
            Self::Not(node) => !node.accepts(frame, told, names),
            Self::Kind(kind) => is(*kind, frame, told),
            Self::Compare(field, operator, values) => {
                compare(*field, *operator, values, frame, told, names)
            }
            Self::Row(text) => {
                let row = format!("{} {} {} {}", told.protocol, told.from, told.to, told.info);
                let mut named =
                    told.facts.addresses.iter().flatten().flat_map(|end| names.all(*end));
                row.to_lowercase().contains(text.as_str())
                    || named.any(|name| name.contains(text.as_str()))
            }
        }
    }

    fn uses_names(&self) -> bool {
        match self {
            Self::All(nodes) | Self::One(nodes) => nodes.iter().any(Self::uses_names),
            Self::Not(node) => node.uses_names(),
            Self::Compare(field, ..) => matches!(field, Field::Host(_)),
            Self::Row(_) => true,
            Self::Kind(_) => false,
        }
    }
}

impl Filter {
    pub fn accepts(&self, frame: &Frame, told: &Summary, names: &Names) -> bool {
        self.root.accepts(frame, told, names)
    }

    /// Then a new name can change what it accepts.
    pub fn uses_names(&self) -> bool {
        self.root.uses_names()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::summary;
    use crate::decode::tests::{dns_question, frame, packet};

    fn accepts(text: &str, frame: &Frame) -> bool {
        let filter = parse(text).unwrap_or_else(|why| panic!("{text}: {why}")).unwrap();
        let names = crate::names::tests::with("10.0.0.2", &["www.a.fr", "b.fr"]);
        filter.accepts(frame, &summary(frame), &names)
    }

    /// From 10.0.0.1:49152 to 10.0.0.2:443.
    fn tcp(flags: u8, content: &[u8]) -> Frame {
        let mut bytes = vec![0xc0, 0, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, flags];
        bytes.extend([0; 6]);
        bytes.extend(content);
        packet(6, &bytes)
    }

    #[test]
    fn fields_are_compared_as_in_wireshark() {
        let hello = tcp(24, &[0x16, 3, 1, 0, 1, 1, b'G']);
        for (text, expected) in [
            ("tcp", true),
            ("udp or icmp", false),
            ("tls && !http", true),
            ("ip.addr == 10.0.0.2", true),
            ("ip.src == 10.0.0.2", false),
            ("ip.dst == 10.0.0.0/24", true),
            // Equal on one side is enough to refuse it.
            ("ip.addr != 10.0.0.2", false),
            ("ip.addr != 10.0.0.9", true),
            ("!(ip.addr == 10.0.0.9)", true),
            // What is absent is neither equal nor different.
            ("udp.port != 1", false),
            ("dns.qry.name != a", false),
            ("ipv6 or arp", false),
            ("tcp.port == 443", true),
            ("tcp.srcport eq 443", false),
            ("tcp.dstport in {80 443}", true),
            ("port in {1..5, 49000..50000}", true),
            ("tcp.port > 49152", false),
            ("tcp.port >= 49152", true),
            ("tcp.len == 7 and frame.len == 61", true),
            ("tcp.flags.syn == 1 or tcp.flags.push == 0", false),
            ("eth.src == 02-00-00-00-00-02", true),
            ("frame contains \"G\" and not frame contains g", true),
            ("sortant and not entrant", true),
            ("10.0.0.1 and :443 and \"tls\"", true),
            // "and" binds first.
            ("tcp or udp and udp", true),
            ("(tcp or udp) and udp", false),
            ("NOT ARP AND TCP", true),
            ("ip.host == b.fr and ip.dst_host contains A.FR", true),
            ("ip.src_host contains fr or ip.host != b.fr", false),
            ("\"www.a\"", true),
        ] {
            assert_eq!(accepts(text, &hello), expected, "{text}");
        }
        assert!(accepts("syn and not tcp.flags.ack == 1", &tcp(2, &[])));
        assert!(accepts("http and frame contains \"GET /\"", &tcp(24, b"GET / HTTP/1.1\r\n")));
        let question = dns_question(b"\x03WWW\x03com\0\0\x01\0\x01");
        assert!(accepts("dns.qry.name == www.com and dns and udp.dstport == 53", &question));
        assert!(accepts("dns.qry.name contains \"w.c\"", &question));
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 2, 10, 0, 0, 1];
        arp.extend([0, 0, 0, 0, 0, 0, 10, 0, 0, 9]);
        assert!(accepts("arp and ip.dst == 10.0.0.9 and not ip", &frame(0x0806, &arp)));
    }

    #[test]
    fn what_is_not_understood_is_refused_with_a_reason() {
        for (text, reason) in [
            ("tpc", "mot inconnu : tpc"),
            ("tcp udp", "avant udp, il manque and ou or"),
            ("tcp and", "il manque la suite"),
            ("(tcp", "il manque une )"),
            ("tcp)", "une ) de trop"),
            ("\"abc", "il manque un \""),
            ("\"\"", "n'est pas à sa place"),
            ("ip.addr", "attend une comparaison"),
            ("ip.addr > 1.1.1.1", "ne va pas avec"),
            ("ip.addr == 1.1.1", "n'est pas une adresse"),
            ("tcp.port == 65536", "n'est pas un port"),
            ("tcp.port in {5..1}", "intervalle incorrect"),
            ("tcp.port in {}", "vide"),
            ("tcp.port in {80", "il manque une }"),
            ("tcp & udp", "avant &"),
            ("frame == \"a\"", "ne va pas avec"),
            (":99999", "mot inconnu"),
            ("é&", "mot inconnu"),
        ] {
            let why = parse(text).unwrap_err();
            assert!(why.contains(reason), "{text}: {why}");
        }
        assert_eq!(parse("  "), Ok(None));
        // As deep as the longest filter allows.
        assert!(parse(&"(".repeat(MAX_FILTER)).is_err());
        assert!(parse(&"!".repeat(MAX_FILTER)).is_err());
    }

    #[test]
    fn every_example_of_the_guide_is_right_and_fits_in_80_columns() {
        let width = |text: &str| text.chars().count();
        for (group, text, about) in GUIDE {
            for [group, text, about] in [[group.0, text.0, about.0], [group.1, text.1, about.1]] {
                assert!(parse(text).unwrap().is_some(), "{text}");
                assert!(width(group) <= 9 && width(text) <= 31 && width(about) <= 28, "{text}");
            }
        }
    }

    #[test]
    fn two_filters_add_up() {
        assert_eq!(add(" ", "dns"), "dns");
        assert_eq!(add("tcp", "dns or arp"), "tcp and (dns or arp)");
        assert_eq!(add("dns or arp", "sortant"), "(dns or arp) and sortant");
        assert_eq!(add("tcp or", "dns"), "tcp or dns");
    }

    #[test]
    fn the_last_word_is_completed() {
        assert_eq!(completions("dns and tcp.fl").0, "tcp.fl");
        assert_eq!(completions("dns and (tcp.fl").1.len(), 6);
        assert_eq!(completions("tcp.p"), ("tcp.p", vec!["tcp.port"]));
        assert!(completions("frame contains \"tc").1.is_empty());
        assert!(completions("é").1.is_empty() && completions("").1.is_empty());
    }
}
