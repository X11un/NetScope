//! Talks to the privileged service.

use std::fmt;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use netscope_proto::{
    Cause, MAX_ANSWER, Mode, Programs, Refusal, Request, Response, SOCKET, State, Status,
};

const PATIENCE: Duration = Duration::from_secs(1);
const PERIOD: Duration = Duration::from_millis(500);
/// A little less than a second, reached at every second `PERIOD`.
const PROGRAMS_PERIOD: Duration = Duration::from_millis(900);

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
                Refusal::BadAddress => "cette adresse ne peut pas être bloquée",
                Refusal::UnknownCard => "carte réseau inconnue",
                Refusal::CardInUse => {
                    "un autre programme XDP utilise déjà cette carte : il n'est pas remplacé"
                }
                Refusal::FilterAlreadyOn => "un filtre est déjà actif : désactivez-le d'abord",
                Refusal::NothingToConfirm => "aucun filtre à confirmer : le délai est passé",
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
        Response::Programs(_) => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

pub fn ask_programs() -> Result<Programs, Failure> {
    match exchange(&Request::Programs {})? {
        Response::Programs(programs) => Ok(programs),
        Response::Refused(refusal) => Err(Failure::Refused(refusal)),
        Response::Status(_) => Err(Failure::Refused(Refusal::BadRequest)),
    }
}

fn exchange(request: &Request) -> Result<Response, Failure> {
    let path = std::env::var_os("NETSCOPE_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from);
    let mut stream = UnixStream::connect(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => Failure::Absent,
        _ => Failure::Silent,
    })?;
    let mut exchange = || {
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        // A refusal can come before the request is read: look for it anyway.
        _ = stream.write_all(&line);
        let mut answer = Vec::new();
        let limit = MAX_ANSWER.try_into().unwrap_or(u64::MAX);
        BufReader::new(&stream).take(limit).read_until(b'\n', &mut answer)?;
        Ok::<Response, std::io::Error>(serde_json::from_slice(&answer)?)
    };
    exchange().map_err(|_| Failure::Silent)
}

pub enum Answer {
    /// `asked` is false for the periodic reading.
    Filter {
        asked: bool,
        result: Result<Status, Failure>,
    },
    Programs(Result<Programs, Failure>),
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
            loop {
                let (asked, request) = match wanted.recv_timeout(PERIOD) {
                    Ok(request) => (true, request),
                    Err(RecvTimeoutError::Timeout) => (false, Request::Status {}),
                    Err(RecvTimeoutError::Disconnected) => return,
                };
                if answered.send(Answer::Filter { asked, result: ask(&request) }).is_err() {
                    return;
                }
                if Instant::now() >= programs_at {
                    programs_at = Instant::now() + PROGRAMS_PERIOD;
                    if answered.send(Answer::Programs(ask_programs())).is_err() {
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
        State::Off(Cause::CardRemoved) => "retiré : la carte a disparu".into(),
    }
}

pub fn describe_mode(mode: Mode) -> &'static str {
    match mode {
        Mode::Native => "XDP natif",
        Mode::Generic => "XDP générique",
    }
}

pub fn describe_count(blocked: Option<u64>) -> String {
    match blocked {
        None => "nombre de paquets bloqués inconnu".into(),
        Some(0) => "aucun paquet bloqué".into(),
        Some(1) => "1 paquet bloqué".into(),
        Some(count) => format!("{count} paquets bloqués"),
    }
}
