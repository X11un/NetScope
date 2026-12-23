//! Talks to the privileged service.

use std::fmt;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use netscope_proto::{
    Cause, Direction, Filter, History, Kind, MAX_ANSWER, Mode, Names, PortOwner, Programs, Refusal,
    Request, Response, Rule, SOCKET, State, Status,
};

use crate::link;
use crate::text::escape;

const PATIENCE: Duration = Duration::from_secs(1);
const PERIOD: Duration = Duration::from_millis(500);
/// A little less than a second, reached at every second `PERIOD`.
const PROGRAMS_PERIOD: Duration = Duration::from_millis(900);
const HISTORY_PERIOD: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No service, so no filter either: the kernel drops them with it.
    Absent,
    /// It is there but does not answer: a filter may be on.
    Silent,
    Refused(Refusal),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "le service netscoped n'est pas lancé : aucun filtre n'est actif",
            Self::Silent => {
                "le service netscoped ne répond pas : un filtre confirmé peut être encore actif"
            }
            Self::Refused(refusal) => match refusal {
                Refusal::NotAllowed => "le service refuse les demandes de cet utilisateur",
                Refusal::BadRequest => {
                    "le service n'a pas compris : c'est peut-être une ancienne version, à relancer"
                }
                Refusal::UnknownCard => "carte réseau inconnue",
                Refusal::UnsupportedCard => "cette carte n'est ni Ethernet ni Wi-Fi",
                Refusal::CardInUse => {
                    "un autre programme XDP utilise déjà cette carte : il n'est pas remplacé"
                }
                Refusal::TooManyFilters => "la liste est pleine : supprimez un filtre",
                Refusal::AlreadyListed => "ce filtre est déjà dans la liste",
                Refusal::UnknownFilter => "ce filtre n'existe plus",
                Refusal::NothingToConfirm => "ce filtre n'est plus à l'essai : le délai est passé",
                Refusal::NoProgramControl => {
                    "ce noyau ne permet pas de bloquer un programme (BPF LSM absent)"
                }
                Refusal::NoHistory => "l'historique est désactivé : touche o pour l'activer",
                Refusal::NoCapture => "la capture est désactivée : touche o pour l'activer",
                Refusal::NoNames => {
                    "les noms des sites sont désactivés : touche o pour les activer"
                }
                Refusal::CaptureInUse => "une autre capture est déjà en cours",
                Refusal::Internal => "le service a échoué ; son journal dit pourquoi",
            },
        })
    }
}

/// Asks about the filter.
pub fn ask(request: &Request) -> Result<Status, Failure> {
    match exchange(request)? {
        Response::Status(status) => Ok(status),
        Response::Refused(refusal) => Err(Failure::Refused(refusal)),
        _ => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

pub fn ask_programs() -> Result<Programs, Failure> {
    match exchange(&Request::Programs {})? {
        Response::Programs(programs) => Ok(programs),
        Response::Refused(refusal) => Err(Failure::Refused(refusal)),
        _ => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

fn ask_history(request: &Request) -> Result<History, Failure> {
    match exchange(request)? {
        Response::History(history) => Ok(history),
        Response::Refused(refusal) => Err(Failure::Refused(refusal)),
        _ => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

pub fn ask_ports() -> Result<Vec<PortOwner>, Failure> {
    match exchange(&Request::Ports {})? {
        Response::Ports(owners) => Ok(owners),
        Response::Refused(refusal) => Err(Failure::Refused(refusal)),
        _ => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

fn ask_names(known: u64) -> Result<Names, Failure> {
    match exchange(&Request::Names { known })? {
        Response::Names(names) => Ok(names),
        Response::Refused(refusal) => Err(Failure::Refused(refusal)),
        _ => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

/// The answer, and the rest of what the service sends.
pub fn open(request: &Request) -> Result<(Response, BufReader<UnixStream>), Failure> {
    let path = std::env::var_os("NETSCOPE_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from);
    let mut stream = UnixStream::connect(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => Failure::Absent,
        _ => Failure::Silent,
    })?;
    let exchange = || {
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        // A refusal can come before the request is read: look for it anyway.
        _ = stream.write_all(&line);
        let mut answer = Vec::new();
        let limit = MAX_ANSWER.try_into().unwrap_or(u64::MAX);
        let mut reader = BufReader::new(stream);
        (&mut reader).take(limit).read_until(b'\n', &mut answer)?;
        Ok::<_, std::io::Error>((serde_json::from_slice(&answer)?, reader))
    };
    exchange().map_err(|_| Failure::Silent)
}

fn exchange(request: &Request) -> Result<Response, Failure> {
    open(request).map(|(response, _)| response)
}

pub enum Answer {
    /// `asked` is false for the periodic reading.
    Filter {
        asked: bool,
        result: Result<Status, Failure>,
    },
    /// With `link::total()` at the same moment: a second apart, a fast download
    /// would look like hidden traffic.
    Programs(Result<Programs, Failure>, Option<[u64; 2]>),
    History(Result<History, Failure>),
    /// Only when they changed.
    Names(Names),
}

/// Asks from its own thread, so that a slow service never freezes the screen.
pub struct Worker {
    pub requests: Sender<Request>,
    pub answers: Receiver<Answer>,
}

impl Worker {
    pub fn start() -> std::io::Result<Self> {
        let (requests, wanted) = channel();
        let (answered, answers) = channel();
        thread::Builder::new().name("service".into()).spawn(move || {
            let mut programs_at = Instant::now();
            let mut history_at = programs_at;
            let mut names_wanted = false;
            let mut names_known = 0;
            loop {
                let (asked, request) = match wanted.recv_timeout(PERIOD) {
                    Ok(request) => (true, request),
                    Err(RecvTimeoutError::Timeout) => (false, Request::Status {}),
                    Err(RecvTimeoutError::Disconnected) => return,
                };
                let answer = if request == (Request::ForgetHistory {}) {
                    Answer::History(ask_history(&request))
                } else {
                    Answer::Filter { asked, result: ask(&request) }
                };
                if let Answer::Filter { result: Ok(status), .. } = &answer {
                    names_wanted = status.options.names;
                }
                if answered.send(answer).is_err() {
                    return;
                }
                if Instant::now() >= programs_at {
                    programs_at = Instant::now() + PROGRAMS_PERIOD;
                    // Before the programs, whose addresses they name.
                    if names_wanted
                        && let Ok(names) = ask_names(names_known)
                        && names.list.is_some()
                    {
                        names_known = names.revision;
                        if answered.send(Answer::Names(names)).is_err() {
                            return;
                        }
                    } else if !names_wanted {
                        // The screen forgets them too: all are to be told again.
                        names_known = 0;
                    }
                    let programs = ask_programs();
                    if answered.send(Answer::Programs(programs, link::total())).is_err() {
                        return;
                    }
                }
                if Instant::now() >= history_at {
                    history_at = Instant::now() + HISTORY_PERIOD;
                    let history = ask_history(&Request::History {});
                    if answered.send(Answer::History(history)).is_err() {
                        return;
                    }
                }
            }
        })?;
        Ok(Self { requests, answers })
    }
}

pub fn describe(state: State) -> String {
    match state {
        State::Trial { milliseconds_left } => {
            format!("à l'essai, annulé dans {} s", milliseconds_left.div_ceil(1000))
        }
        State::Confirmed => "actif".into(),
        State::Off(Cause::Requested) => "désactivé".into(),
        State::Off(Cause::NotConfirmed) => "annulé : pas confirmé à temps".into(),
        State::Off(Cause::Restarted) => "désactivé au démarrage du service".into(),
        State::Off(Cause::Lost) => "retiré par le noyau : la carte a-t-elle disparu ?".into(),
    }
}

pub fn describe_mode(mode: Mode) -> &'static str {
    match mode {
        Mode::Native => "XDP natif",
        Mode::Generic => "XDP générique",
    }
}

pub fn describe_count(filter: &Filter) -> String {
    let what = match (&filter.rule, filter.blocked) {
        (_, None) => return "nombre de blocages inconnu".into(),
        (_, Some(0)) => return "rien de bloqué".into(),
        (Rule::Program { .. }, Some(1)) => "tentative bloquée",
        (Rule::Program { .. }, _) => "tentatives bloquées",
        (Rule::Traffic { .. }, Some(1)) => "paquet bloqué",
        (Rule::Traffic { .. }, _) => "paquets bloqués",
    };
    format!("{} {what}", filter.blocked.unwrap_or(0))
}

fn describe_protocol(protocol: Kind) -> &'static str {
    match protocol {
        Kind::Tcp => "tcp",
        Kind::Udp => "udp",
        Kind::Ping => "ping",
    }
}

/// For a list: "10.0.0.0/8 tcp 22 · eno1".
pub fn label(rule: &Rule) -> String {
    match rule {
        Rule::Program { path } => escape(path.as_bytes()),
        Rule::Traffic { card, network, protocol, port, .. } => {
            let mut text = network.map_or_else(|| "toutes adresses".into(), |n| n.to_string());
            if let Some(protocol) = protocol {
                text = format!("{text} {}", describe_protocol(*protocol));
            }
            if let Some(port) = port {
                text = format!("{text} port {port}");
            }
            format!("{text} · {}", escape(card.as_bytes()))
        }
    }
}

/// What the rule blocks, as the end of a sentence.
pub fn describe_rule(rule: &Rule) -> String {
    let Rule::Traffic { direction, card, network, protocol, port } = rule else {
        return format!("tout le réseau de {}", label(rule));
    };
    let mut text = match (direction, network) {
        (Direction::In, None) => "ce qui arrive".into(),
        (Direction::In, Some(network)) => format!("ce qui arrive de {network}"),
        (Direction::Out, None) => "ce qui part".into(),
        (Direction::Out, Some(network)) => format!("ce qui part vers {network}"),
    };
    if let Some(protocol) = protocol {
        text = format!("{text}, en {}", describe_protocol(*protocol));
    }
    if let Some(port) = port {
        // Always the port of destination.
        text = match direction {
            Direction::In => format!("{text}, sur le port {port} de cette machine"),
            Direction::Out => format!("{text}, vers le port {port}"),
        };
    }
    format!("{text} ({})", escape(card.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_told_in_plain_words() {
        let rule = |direction, network: Option<&str>, protocol, port| {
            let network = network.map(|text| text.parse().unwrap());
            describe_rule(&Rule::Traffic {
                direction,
                card: "a\x1b".into(),
                network,
                protocol,
                port,
            })
        };
        assert_eq!(rule(Direction::In, None, None, None), "ce qui arrive (a\\x1b)");
        assert_eq!(
            rule(Direction::Out, Some("10.0.0.0/8"), Some(Kind::Tcp), Some(25)),
            "ce qui part vers 10.0.0.0/8, en tcp, vers le port 25 (a\\x1b)"
        );
        assert_eq!(
            describe_rule(&Rule::Program { path: "/bin/x".into() }),
            "tout le réseau de /bin/x"
        );
    }
}
