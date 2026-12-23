//! Listens on the local socket.
//!
//! One thread waits for everything at once, with a time limit on each client:
//! nobody can delay the cancellation of a filter.

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use netscope_proto::{MAX_LINE, Refusal, Request, Response};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::time::{ClockId, clock_gettime};

use crate::engine::{Engine, Kernel};

const MAX_CLIENTS: usize = 16;
const CLIENT_TIME: Duration = Duration::from_secs(2);

/// CLOCK_MONOTONIC, the clock of `bpf_ktime_get_ns()` too.
pub fn now() -> Duration {
    // The kernel never gives a negative time here.
    Duration::try_from(clock_gettime(ClockId::Monotonic)).unwrap_or_default()
}

struct Client {
    stream: UnixStream,
    input: Vec<u8>,
    until: Duration,
}

/// Who may ask: root and one user. The kernel vouches for the identity.
fn is_allowed(stream: &UnixStream, user: Option<u32>) -> bool {
    socket_peercred(stream).is_ok_and(|peer| peer.uid.is_root() || Some(peer.uid.as_raw()) == user)
}

fn parse(line: &[u8]) -> Result<Request, Refusal> {
    serde_json::from_slice(line).map_err(|_| Refusal::BadRequest)
}

/// The socket never blocks; an answer always fits in its empty buffer.
fn reply(mut stream: &UnixStream, response: &Response) {
    if let Ok(mut line) = serde_json::to_vec(response) {
        line.push(b'\n');
        // A client that left does not matter.
        _ = stream.write_all(&line);
    }
}

impl Client {
    /// Reads what came. Returns the request, or None if it is not complete.
    fn read(&mut self) -> io::Result<Option<Result<Request, Refusal>>> {
        let mut buffer = [0; MAX_LINE];
        let count = match self.stream.read(&mut buffer) {
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
            {
                return Ok(None);
            }
            other => other?,
        };
        if count == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.input.extend(&buffer[..count]);
        if let Some(end) = self.input.iter().position(|&byte| byte == b'\n') {
            return Ok(Some(parse(&self.input[..end])));
        }
        Ok((self.input.len() >= MAX_LINE).then_some(Err(Refusal::BadRequest)))
    }
}

/// Serves until something can be read from `stop`.
pub fn serve<K: Kernel>(
    listener: &UnixListener,
    stop: &UnixStream,
    user: Option<u32>,
    engine: &mut Engine<K>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut clients: Vec<Client> = Vec::new();
    loop {
        engine.refresh(now());
        clients.retain(|client| client.until > now());

        let next = clients.iter().map(|client| client.until).chain(engine.trial_end()).min();
        let wait = next.map(|time| time.saturating_sub(now()));
        let wait = wait.and_then(|wait| Timespec::try_from(wait).ok());
        // While all places are taken, new clients wait in the queue of the socket.
        let accept = if clients.len() < MAX_CLIENTS { PollFlags::IN } else { PollFlags::empty() };
        let mut sources = vec![PollFd::new(stop, PollFlags::IN), PollFd::new(listener, accept)];
        sources.extend(clients.iter().map(|client| PollFd::new(&client.stream, PollFlags::IN)));
        match poll(&mut sources, wait.as_ref()) {
            Err(Errno::INTR) => continue,
            other => other?,
        };
        let ready: Vec<bool> = sources.iter().map(|source| !source.revents().is_empty()).collect();
        if ready[0] {
            return Ok(());
        }

        let mut readable = ready[2..].iter();
        clients.retain_mut(|client| {
            if readable.next() != Some(&true) {
                return true;
            }
            match client.read() {
                Ok(None) => return true,
                Ok(Some(Ok(request))) => reply(&client.stream, &engine.answer(request, now())),
                Ok(Some(Err(refusal))) => reply(&client.stream, &Response::Refused(refusal)),
                Err(_) => {}
            }
            false
        });

        if ready[1] {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    // Strangers are answered at once and never take a place.
                    if is_allowed(&stream, user) {
                        let until = now() + CLIENT_TIME;
                        clients.push(Client { stream, input: Vec::new(), until });
                    } else {
                        reply(&stream, &Response::Refused(Refusal::NotAllowed));
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                // Out of memory or descriptors: do not spin.
                Err(error) => {
                    eprintln!("netscoped : connexion : {error}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Attached;
    use netscope_proto::{Mode, Status};
    use std::io::BufRead;
    use std::net::IpAddr;

    struct Nothing;
    struct Never;
    impl Kernel for Nothing {
        type Attached = Never;
        fn attach(&mut self, _: &str, _: IpAddr, _: Duration) -> Result<Never, Refusal> {
            Err(Refusal::UnknownCard)
        }
    }
    impl Attached for Never {
        fn mode(&self) -> Mode {
            Mode::Generic
        }
        fn confirm(&mut self) -> Result<(), Refusal> {
            Ok(())
        }
        fn blocked_packets(&self) -> Option<u64> {
            None
        }
        fn in_place(&self) -> bool {
            true
        }
    }

    /// Runs a server that accepts `user`, and sends it raw bytes.
    fn exchange(name: &str, user: Option<u32>, messages: &[&[u8]]) -> Vec<Response> {
        let path = std::env::temp_dir().join(format!("netscoped-{}-{name}", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let (stop, mut stopper) = UnixStream::pair().unwrap();
        let answers = std::thread::scope(|scope| {
            scope.spawn(|| serve(&listener, &stop, user, &mut Engine::new(Nothing)).unwrap());
            // A silent client must not hold up the others.
            let _silent = UnixStream::connect(&path).unwrap();
            let answers = messages.iter().map(|message| {
                let mut stream = UnixStream::connect(&path).unwrap();
                // A stranger may already be disconnected.
                _ = stream.write_all(message);
                let mut line = String::new();
                io::BufReader::new(stream).read_line(&mut line).unwrap();
                serde_json::from_str(&line).unwrap()
            });
            let answers = answers.collect();
            stopper.write_all(b".").unwrap();
            answers
        });
        std::fs::remove_file(path).unwrap();
        answers
    }

    #[test]
    fn requests_are_answered_and_nonsense_is_refused() {
        let me = rustix::process::getuid().as_raw();
        let answers = exchange(
            "allowed",
            Some(me),
            &[
                b"{\"request\":\"status\"}\n",
                b"{\"request\":\"block\",\"address\":\"10.0.0.2\",\"card\":\"x\"}\n",
                b"\xff\n",
                &[b' '; MAX_LINE],
            ],
        );
        assert_eq!(
            answers,
            [
                Response::Status(Status { filter: None }),
                Response::Refused(Refusal::UnknownCard),
                Response::Refused(Refusal::BadRequest),
                Response::Refused(Refusal::BadRequest),
            ]
        );
    }

    #[test]
    fn a_stranger_is_refused() {
        if rustix::process::getuid().is_root() {
            return; // root is always allowed
        }
        let answers = exchange("stranger", None, &[b"{\"request\":\"disable\"}\n"]);
        assert_eq!(answers, [Response::Refused(Refusal::NotAllowed)]);
    }
}
