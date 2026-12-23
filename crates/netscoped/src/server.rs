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

const MAX_CLIENTS: usize = 16;
const CLIENT_TIME: Duration = Duration::from_secs(2);

/// What the server serves.
pub trait Handler {
    /// Does what is due at this time.
    fn refresh(&mut self, now: Duration);
    /// When something will be due.
    fn wake(&self) -> Option<Duration>;
    /// `Response::Capturing` starts a stream: then `stream()` gives the rest.
    fn answer(&mut self, request: Request, now: Duration) -> Response;
    /// Adds what is new to `output`. Returns false when it is over.
    fn stream(&mut self, output: &mut Vec<u8>) -> bool;
    /// The client that had the stream left.
    fn end_stream(&mut self);
}

/// CLOCK_MONOTONIC, the clock of `bpf_ktime_get_ns()` too.
pub fn now() -> Duration {
    // The kernel never gives a negative time here.
    Duration::try_from(clock_gettime(ClockId::Monotonic)).unwrap_or_default()
}

struct Client {
    stream: UnixStream,
    input: Vec<u8>,
    /// What is left to send, once there is an answer.
    output: Vec<u8>,
    /// None for a stream, which lasts as long as its client.
    until: Option<Duration>,
}

/// Who may ask: root and one user. The kernel vouches for the identity.
fn is_allowed(stream: &UnixStream, user: Option<u32>) -> bool {
    socket_peercred(stream).is_ok_and(|peer| peer.uid.is_root() || Some(peer.uid.as_raw()) == user)
}

fn parse(line: &[u8]) -> Result<Request, Refusal> {
    serde_json::from_slice(line).map_err(|_| Refusal::BadRequest)
}

fn line(response: &Response) -> Vec<u8> {
    // These types always become JSON.
    let mut line = serde_json::to_vec(response).unwrap_or_default();
    line.push(b'\n');
    line
}

impl Client {
    fn is_stream(&self) -> bool {
        self.until.is_none()
    }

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

    /// Sends what the socket takes now.
    fn write(&mut self) -> io::Result<()> {
        match self.stream.write(&self.output) {
            Ok(count) => {
                self.output.drain(..count);
                Ok(())
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Goes on with this client. Returns whether it is still there.
    fn advance(&mut self, handler: &mut impl Handler) -> bool {
        if self.is_stream() {
            // Nothing more to ask: if something comes, it is the end.
            let mut byte = [0];
            let silent = matches!(&self.stream.read(&mut byte),
                Err(error) if error.kind() == ErrorKind::WouldBlock);
            return silent && (self.output.is_empty() || self.write().is_ok());
        }
        if self.output.is_empty() {
            let response = match self.read() {
                Ok(None) => return true,
                Ok(Some(Ok(request))) => handler.answer(request, now()),
                Ok(Some(Err(refusal))) => Response::Refused(refusal),
                Err(_) => return false,
            };
            self.output = line(&response);
            if response == Response::Capturing {
                self.until = None;
                return true;
            }
        }
        self.write().is_ok() && !self.output.is_empty()
    }
}

/// Serves until something can be read from `stop`.
pub fn serve(
    listener: &UnixListener,
    stop: &UnixStream,
    user: Option<u32>,
    handler: &mut impl Handler,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut clients: Vec<Client> = Vec::new();
    loop {
        handler.refresh(now());
        clients.retain(|client| client.until.is_none_or(|until| until > now()));
        clients.retain_mut(|client| {
            !client.is_stream() || handler.stream(&mut client.output) || {
                handler.end_stream();
                false
            }
        });

        let next = clients.iter().filter_map(|client| client.until).chain(handler.wake()).min();
        let wait = next.map(|time| time.saturating_sub(now()));
        let wait = wait.and_then(|wait| Timespec::try_from(wait).ok());
        // While all places are taken, new clients wait in the queue of the socket.
        let accept = if clients.len() < MAX_CLIENTS { PollFlags::IN } else { PollFlags::empty() };
        let mut sources = vec![PollFd::new(stop, PollFlags::IN), PollFd::new(listener, accept)];
        sources.extend(clients.iter().map(|client| {
            let wanted = match (client.output.is_empty(), client.is_stream()) {
                (true, _) => PollFlags::IN,
                (false, true) => PollFlags::IN | PollFlags::OUT,
                (false, false) => PollFlags::OUT,
            };
            PollFd::new(&client.stream, wanted)
        }));
        match poll(&mut sources, wait.as_ref()) {
            Err(Errno::INTR) => continue,
            other => other?,
        };
        let ready: Vec<bool> = sources.iter().map(|source| !source.revents().is_empty()).collect();
        if ready[0] {
            return Ok(());
        }

        let mut ready_clients = ready[2..].iter();
        clients.retain_mut(|client| {
            let stays = ready_clients.next() != Some(&true) || client.advance(handler);
            if !stays && client.is_stream() {
                handler.end_stream();
            }
            stays
        });

        if ready[1] {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(true)?;
                    // Strangers are answered at once and never take a place.
                    if is_allowed(&stream, user) {
                        let until = Some(now() + CLIENT_TIME);
                        clients.push(Client {
                            stream,
                            input: Vec::new(),
                            output: Vec::new(),
                            until,
                        });
                    } else {
                        // So short that it fits; if they left, it does not matter.
                        _ = stream.write_all(&line(&Response::Refused(Refusal::NotAllowed)));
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
    use netscope_proto::{
        Flow, MAX_ANSWER, MAX_FLOWS, MAX_PATH, ProgramPath, Programs, Protocol, Status,
    };
    use std::io::BufRead;

    /// Its list of programs is larger than the buffer of a socket.
    struct Fake;

    impl Handler for Fake {
        fn refresh(&mut self, _: Duration) {}
        fn wake(&self) -> Option<Duration> {
            None
        }
        fn stream(&mut self, _: &mut Vec<u8>) -> bool {
            false
        }
        fn end_stream(&mut self) {}
        fn answer(&mut self, request: Request, _: Duration) -> Response {
            match request {
                Request::Programs {} => Response::Programs(large()),
                Request::Status {} => Response::Status(Status::default()),
                _ => Response::Refused(Refusal::UnknownFilter),
            }
        }
    }

    /// The largest answer: long names, all escaped by JSON.
    fn large() -> Programs {
        let name = "\u{1}".repeat(16);
        let flow = Flow {
            pid: u32::MAX,
            user: u32::MAX,
            name: name.clone(),
            executable: Some("\u{1}".repeat(36)),
            address: "1111:2222:3333:4444:5555:6666:7777:8888".parse().unwrap(),
            port: u16::MAX,
            protocol: Protocol::Tcp,
            served: false,
            received: u64::MAX,
            sent: u64::MAX,
        };
        let path = ProgramPath { pid: u32::MAX, name, path: "\u{1}".repeat(MAX_PATH) };
        Programs {
            started: 0,
            read: 1,
            flows: vec![flow; MAX_FLOWS],
            paths: vec![path; MAX_FLOWS],
            complete: false,
        }
    }

    #[test]
    fn a_large_answer_arrives_whole() {
        let me = rustix::process::getuid().as_raw();
        let expected = Response::Programs(large());
        assert!(line(&expected).len() <= MAX_ANSWER);
        assert_eq!(exchange("large", Some(me), &[b"{\"request\":\"programs\"}\n"]), [expected]);
    }

    /// Runs a server that accepts `user`, and sends it raw bytes.
    fn exchange(name: &str, user: Option<u32>, messages: &[&[u8]]) -> Vec<Response> {
        let path = std::env::temp_dir().join(format!("netscoped-{}-{name}", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let (stop, mut stopper) = UnixStream::pair().unwrap();
        let answers = std::thread::scope(|scope| {
            scope.spawn(|| serve(&listener, &stop, user, &mut Fake).unwrap());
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
                b"{\"request\":\"enable\",\"id\":1}\n",
                b"\xff\n",
                &[b' '; MAX_LINE],
            ],
        );
        assert_eq!(
            answers,
            [
                Response::Status(Status::default()),
                Response::Refused(Refusal::UnknownFilter),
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
        let answers = exchange("stranger", None, &[b"{\"request\":\"disable_all\"}\n"]);
        assert_eq!(answers, [Response::Refused(Refusal::NotAllowed)]);
    }
}
