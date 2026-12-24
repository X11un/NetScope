//! Talks to the privileged service.

use std::fmt;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use netscope_proto::{
    Cause, Direction, Filter, History, Kind, MAX_ANSWER, Names, PortOwner, Programs, Refusal,
    Request, Response, Rule, SOCKET, State, Status,
};

use crate::lang::tr;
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
            Self::Absent => tr(
                "le service netscoped n'est pas lancé : aucun filtre n'est actif",
                "the netscoped service is not running: no filter is active",
            ),
            Self::Silent => tr(
                "le service netscoped ne répond pas : un filtre confirmé peut être encore actif",
                "the netscoped service does not answer: a confirmed filter may still be active",
            ),
            Self::Refused(refusal) => match refusal {
                Refusal::NotAllowed => tr(
                    "le service refuse les demandes de cet utilisateur",
                    "the service refuses requests from this user",
                ),
                Refusal::BadRequest => tr(
                    "le service n'a pas compris : c'est peut-être une ancienne version, à relancer",
                    "the service did not understand: it may be an old version, to restart",
                ),
                Refusal::UnknownCard => tr("carte réseau inconnue", "unknown network card"),
                Refusal::UnsupportedCard => tr(
                    "cette carte n'est ni Ethernet ni Wi-Fi",
                    "this card is neither Ethernet nor Wi-Fi",
                ),
                Refusal::CardInUse => tr(
                    "un autre programme XDP utilise déjà cette carte : il n'est pas remplacé",
                    "another XDP program already uses this card: it is not replaced",
                ),
                Refusal::TooManyFilters => tr(
                    "la liste est pleine : supprimez un filtre",
                    "the list is full: delete a filter",
                ),
                Refusal::AlreadyListed => {
                    tr("ce filtre est déjà dans la liste", "this filter is already in the list")
                }
                Refusal::UnknownFilter => {
                    tr("ce filtre n'existe plus", "this filter no longer exists")
                }
                Refusal::NothingToConfirm => tr(
                    "ce filtre n'est plus à l'essai : le délai est passé",
                    "this filter is no longer on trial: the time is over",
                ),
                Refusal::NoProgramControl => tr(
                    "ce noyau ne permet pas de bloquer un programme (BPF LSM absent)",
                    "this kernel cannot block a program (no BPF LSM)",
                ),
                Refusal::NoHistory => tr(
                    "l'historique est désactivé : touche o pour l'activer",
                    "the history is off: press o to turn it on",
                ),
                Refusal::NoCapture => tr(
                    "la capture est désactivée : touche o pour l'activer",
                    "the capture is off: press o to turn it on",
                ),
                Refusal::NoNames => tr(
                    "les noms des sites sont désactivés : touche o pour les activer",
                    "the names of sites are off: press o to turn them on",
                ),
                Refusal::CaptureInUse => {
                    tr("une autre capture est déjà en cours", "another capture is already running")
                }
                Refusal::Internal => tr(
                    "le service a échoué ; son journal dit pourquoi",
                    "the service failed; its log says why",
                ),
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
            tr!(
                "à l'essai, annulé dans {} s",
                "on trial, cancelled in {} s",
                milliseconds_left.div_ceil(1000)
            )
        }
        State::Confirmed => tr("actif", "active").into(),
        State::Off(Cause::Requested) => tr("désactivé", "off").into(),
        State::Off(Cause::NotConfirmed) => {
            tr("annulé : pas confirmé à temps", "cancelled: not confirmed in time").into()
        }
        State::Off(Cause::Restarted) => {
            tr("désactivé au démarrage du service", "turned off when the service started").into()
        }
        State::Off(Cause::Lost) => tr(
            "retiré par le noyau : la carte a-t-elle disparu ?",
            "removed by the kernel: is the card gone?",
        )
        .into(),
    }
}

pub fn describe_count(filter: &Filter) -> String {
    let what = match (&filter.rule, filter.blocked) {
        (_, None) => return tr("nombre de blocages inconnu", "unknown number of blocks").into(),
        (_, Some(0)) => return tr("rien de bloqué", "nothing blocked").into(),
        (Rule::Program { .. }, Some(1)) => tr("tentative bloquée", "attempt blocked"),
        (Rule::Program { .. }, _) => tr("tentatives bloquées", "attempts blocked"),
        (Rule::Traffic { .. }, Some(1)) => tr("paquet bloqué", "packet blocked"),
        (Rule::Traffic { .. }, _) => tr("paquets bloqués", "packets blocked"),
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
            let mut text = network
                .map_or_else(|| tr("toutes adresses", "all addresses").into(), |n| n.to_string());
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
        return tr!("tout le réseau de {}", "all network access of {}", label(rule));
    };
    let mut text = match (direction, network) {
        (Direction::In, None) => tr("ce qui arrive", "what arrives").into(),
        (Direction::In, Some(network)) => {
            tr!("ce qui arrive de {network}", "what arrives from {network}")
        }
        (Direction::Out, None) => tr("ce qui part", "what leaves").into(),
        (Direction::Out, Some(network)) => {
            tr!("ce qui part vers {network}", "what leaves to {network}")
        }
    };
    if let Some(protocol) = protocol {
        text = tr!("{text}, en {}", "{text}, over {}", describe_protocol(*protocol));
    }
    if let Some(port) = port {
        // Always the port of destination.
        text = match direction {
            Direction::In => tr!(
                "{text}, sur le port {port} de cette machine",
                "{text}, on port {port} of this machine"
            ),
            Direction::Out => tr!("{text}, vers le port {port}", "{text}, to port {port}"),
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
