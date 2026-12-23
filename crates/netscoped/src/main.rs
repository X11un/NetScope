//! The privileged part of NetScope: loads the eBPF program and applies the
//! filters asked by the interface through a local socket.

mod capture;
mod deny;
mod engine;
mod history;
mod kernel;
mod names;
mod observer;
mod ports;
mod privileges;
mod server;
mod store;
mod tables;
mod traffic;

use std::error::Error;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use capture::Capture;
use history::Recorder;
use names::Watcher;
use netscope_proto::{Choice, Options, Refusal, Request, Response, SOCKET, is_card_name};
use observer::Observer;
use ports::Ports;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

/// The files of the data directory.
const OPTIONS: &str = "options.json";
const FILTERS: &str = "filtres.json";
const HISTORY: &str = "historique.json";

const HELP: &str = "\
netscoped : le service de NetScope, qui applique les filtres.

Utilisation : netscoped [--uid NUMÉRO] [--donnees DOSSIER]

  --uid NUMÉRO       utilisateur autorisé, en plus de root
  --donnees DOSSIER  où garder les options, les filtres confirmés et l'historique
                     (par défaut : /run/netscope, vidé quand la machine s'arrête)

Quand il s'arrête, quelle qu'en soit la raison, tous ses filtres cessent d'agir.
Gardés dans la liste, ils sont désactivés au démarrage.
";

struct Arguments {
    user: Option<u32>,
    data: PathBuf,
}

fn arguments() -> Option<Arguments> {
    let mut arguments = Arguments { user: None, data: "/run/netscope".into() };
    let mut words = std::env::args_os().skip(1);
    while let Some(word) = words.next() {
        let value = words.next()?;
        match word.to_str()? {
            "--uid" => arguments.user = Some(value.to_str()?.parse().ok()?),
            "--donnees" => arguments.data = value.into(),
            _ => return None,
        }
    }
    Some(arguments)
}

/// Between two readings of the frames.
const CAPTURE_PERIOD: Duration = Duration::from_millis(50);

struct Service {
    engine: engine::Engine<kernel::Bpf>,
    observer: Observer,
    options: Options,
    recorder: Option<Recorder>,
    capture: Option<Capture>,
    names: Option<Watcher>,
    /// From the first question about them.
    ports: Option<Ports>,
    /// The directory of the files.
    data: PathBuf,
    /// The last writing of the list failed.
    unsaved: bool,
}

impl Service {
    fn new(data: PathBuf) -> Self {
        // Under systemd it is there already. Never /var/lib/netscope without it:
        // systemd could not take the directory over.
        if let Err(error) = DirBuilder::new().recursive(true).mode(0o700).create(&data) {
            eprintln!("netscoped : dossier {} : {error}", data.display());
        }
        let mut options: Options = store::read(&data.join(OPTIONS));
        // From before there were options: whoever has a history wants it.
        if !data.join(OPTIONS).exists() {
            options.history = data.join(HISTORY).exists();
        }
        let rules = store::read(&data.join(FILTERS));
        let mut service = Self {
            engine: engine::Engine::new(kernel::Bpf::default(), rules),
            observer: Observer::default(),
            options,
            recorder: None,
            capture: None,
            names: None,
            ports: None,
            data,
            unsaved: false,
        };
        // Without them, the rest still works; the journal says why.
        _ = service.apply();
        service
    }

    /// Starts and stops what the options say.
    fn apply(&mut self) -> Result<(), Refusal> {
        self.observer.set_permanent(self.options.history);
        if !self.options.history {
            self.recorder = None;
            store::forget(&self.data.join(HISTORY));
        } else if self.recorder.is_none() {
            self.recorder = Some(Recorder::new(self.data.join(HISTORY), server::now()));
        }
        if !self.options.capture {
            self.capture = None;
        }
        if !self.options.names {
            self.names = None;
        } else if self.names.is_none() {
            self.names = Some(Watcher::start(server::now())?);
        }
        Ok(())
    }

    fn set(&mut self, choice: Choice, on: bool) -> Result<(), Refusal> {
        let mut options = self.options;
        *options.get_mut(choice) = on;
        store::write(&self.data.join(OPTIONS), &options)
            .map_err(|error| kernel::internal("options non enregistrées", error))?;
        self.options = options;
        self.apply().inspect_err(|_| {
            // Not shown as on while it does nothing.
            *self.options.get_mut(choice) = false;
            _ = store::write(&self.data.join(OPTIONS), &self.options);
        })
    }

    fn ports(&mut self) -> Result<Response, Refusal> {
        let ports = match self.ports.take() {
            Some(ports) => ports,
            None => Ports::start()?,
        };
        let owners = ports.read()?;
        self.ports = Some(ports);
        Ok(Response::Ports(owners))
    }

    fn start_capture(&mut self, card: &str) -> Result<(), Refusal> {
        if !self.options.capture {
            return Err(Refusal::NoCapture);
        }
        if self.capture.is_some() {
            return Err(Refusal::CaptureInUse);
        }
        if !is_card_name(card) {
            return Err(Refusal::UnknownCard);
        }
        self.capture = Some(Capture::start(card)?);
        Ok(())
    }

    fn save(&mut self) {
        let Some(rules) = self.engine.take_change() else { return };
        let path = self.data.join(FILTERS);
        let result = store::write(&path, &rules);
        self.unsaved = result.is_err();
        if let Err(error) = result {
            eprintln!("netscoped : liste {} non enregistrée : {error}", path.display());
        }
    }

    fn command(&mut self, request: Request, now: Duration) -> Response {
        let mut response = self.engine.answer(request, now);
        self.save();
        if let Response::Status(status) = &mut response {
            status.unsaved = self.unsaved;
            status.options = self.options;
        }
        response
    }
}

impl server::Handler for Service {
    fn refresh(&mut self, now: Duration) {
        self.engine.refresh(now);
        self.observer.refresh(now);
        if let Some(recorder) = &mut self.recorder {
            recorder.refresh(&mut self.observer, now);
        }
        if let Some(names) = &mut self.names {
            names.refresh(now);
        }
    }

    fn wake(&self) -> Option<Duration> {
        let recorder = self.recorder.as_ref().map(Recorder::wake);
        let capture = self.capture.as_ref().map(|_| server::now() + CAPTURE_PERIOD);
        let names = self.names.as_ref().map(Watcher::wake);
        let all = [self.engine.trial_end(), self.observer.wake(), recorder, capture, names];
        all.into_iter().flatten().min()
    }

    fn answer(&mut self, request: Request, now: Duration) -> Response {
        match request {
            Request::Programs {} => match self.observer.report(now) {
                Ok(programs) => Response::Programs(programs),
                Err(refusal) => Response::Refused(refusal),
            },
            Request::History {} | Request::ForgetHistory {} => {
                let Some(recorder) = &mut self.recorder else {
                    return Response::Refused(Refusal::NoHistory);
                };
                if request == (Request::ForgetHistory {}) {
                    recorder.forget();
                }
                Response::History(recorder.answer(&mut self.observer, now))
            }
            Request::Names { known } => match &self.names {
                Some(names) => Response::Names(names.answer(known)),
                // It could not start with the service.
                None if self.options.names => Response::Refused(Refusal::Internal),
                None => Response::Refused(Refusal::NoNames),
            },
            Request::Ports {} => self.ports().unwrap_or_else(Response::Refused),
            Request::SetOption { option, on } => match self.set(option, on) {
                Ok(()) => self.command(Request::Status {}, now),
                Err(refusal) => Response::Refused(refusal),
            },
            Request::Capture { card } => match self.start_capture(&card) {
                Ok(()) => Response::Capturing,
                Err(refusal) => Response::Refused(refusal),
            },
            request => self.command(request, now),
        }
    }

    fn stream(&mut self, output: &mut Vec<u8>) -> bool {
        self.capture.as_mut().map(|capture| capture.read(output)).is_some()
    }

    fn end_stream(&mut self) {
        self.capture = None;
    }
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    if let Some(directory) = path.parent() {
        DirBuilder::new().recursive(true).mode(0o755).create(directory)?;
    }
    // A service that was killed leaves its socket behind.
    if fs::symlink_metadata(path).is_ok_and(|file| file.file_type().is_socket()) {
        match UnixStream::connect(path) {
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            _ => return Err(io::Error::other("un service utilise déjà ce socket")),
        }
    }
    let listener = UnixListener::bind(path)?;
    // Anyone may connect: the service checks who asks, and can say no clearly.
    fs::set_permissions(path, Permissions::from_mode(0o666))?;
    Ok(listener)
}

fn run(arguments: Arguments) -> Result<(), Box<dyn Error>> {
    let (stop, stopper) = UnixStream::pair()?;
    for signal in [SIGTERM, SIGINT, SIGHUP] {
        signal_hook::low_level::pipe::register(signal, stopper.try_clone()?)?;
    }
    let socket = Path::new(SOCKET);
    let listener = listen(socket).map_err(|error| format!("socket {SOCKET} : {error}"))?;
    privileges::drop_unneeded().map_err(|error| {
        format!("droits CAP_BPF, CAP_NET_ADMIN et CAP_PERFMON nécessaires : {error}")
    })?;
    println!("netscoped : prêt, aucun filtre actif");
    let mut service = Service::new(arguments.data);
    let result = server::serve(&listener, &stop, arguments.user, &mut service);
    if let Some(recorder) = &mut service.recorder {
        recorder.finish(&mut service.observer, server::now());
    }
    _ = fs::remove_file(socket);
    Ok(result?)
}

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some_and(|word| word == "--help") {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let Some(arguments) = arguments() else {
        eprintln!("netscoped : option incorrecte ; essayez « netscoped --help »");
        return ExitCode::from(2);
    };
    match run(arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netscoped : {error}");
            ExitCode::FAILURE
        }
    }
}
