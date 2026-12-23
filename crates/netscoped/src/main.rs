//! The privileged part of NetScope: loads the eBPF program and applies the
//! filters asked by the interface through a local socket.

mod deny;
mod engine;
mod history;
mod kernel;
mod observer;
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

use history::Recorder;
use netscope_proto::{Refusal, Request, Response, SOCKET};
use observer::Observer;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

const HELP: &str = "\
netscoped : le service de NetScope, qui applique les filtres.

Utilisation : netscoped [--uid NUMÉRO] [--liste CHEMIN] [--historique CHEMIN]

  --uid NUMÉRO         utilisateur autorisé, en plus de root
  --liste CHEMIN       où garder les filtres confirmés (par défaut : nulle part)
  --historique CHEMIN  où garder 30 jours de totaux par programme ; sans cette
                       option, rien n'est retenu

Quand il s'arrête, quelle qu'en soit la raison, tous ses filtres cessent d'agir.
Gardés dans la liste, ils sont désactivés au démarrage.
";

struct Options {
    user: Option<u32>,
    list: Option<PathBuf>,
    history: Option<PathBuf>,
}

fn options() -> Option<Options> {
    let mut options = Options { user: None, list: None, history: None };
    let mut words = std::env::args_os().skip(1);
    while let Some(word) = words.next() {
        let value = words.next()?;
        match word.to_str()? {
            "--uid" => options.user = Some(value.to_str()?.parse().ok()?),
            "--historique" => options.history = Some(value.into()),
            "--liste" => options.list = Some(value.into()),
            _ => return None,
        }
    }
    Some(options)
}

struct Service {
    engine: engine::Engine<kernel::Bpf>,
    observer: Observer,
    recorder: Option<Recorder>,
    list: Option<PathBuf>,
    /// The last writing of the list failed.
    unsaved: bool,
}

impl Service {
    fn save(&mut self) {
        let (Some(path), Some(rules)) = (&self.list, self.engine.take_change()) else { return };
        let result = store::write(path, &rules);
        self.unsaved = result.is_err();
        if let Err(error) = result {
            eprintln!("netscoped : liste {} non enregistrée : {error}", path.display());
        }
    }
}

impl server::Handler for Service {
    fn refresh(&mut self, now: Duration) {
        self.engine.refresh(now);
        self.observer.refresh(now);
        if let Some(recorder) = &mut self.recorder {
            recorder.refresh(&mut self.observer, now);
        }
    }

    fn wake(&self) -> Option<Duration> {
        let recorder = self.recorder.as_ref().map(Recorder::wake);
        [self.engine.trial_end(), self.observer.wake(), recorder].into_iter().flatten().min()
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
            request => {
                let mut response = self.engine.answer(request, now);
                self.save();
                if let Response::Status(status) = &mut response {
                    status.unsaved = self.unsaved;
                }
                response
            }
        }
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

fn run(options: &Options) -> Result<(), Box<dyn Error>> {
    let (stop, stopper) = UnixStream::pair()?;
    for signal in [SIGTERM, SIGINT, SIGHUP] {
        signal_hook::low_level::pipe::register(signal, stopper.try_clone()?)?;
    }
    let socket = Path::new(SOCKET);
    let listener = listen(socket).map_err(|error| format!("socket {SOCKET} : {error}"))?;
    privileges::drop_unneeded().map_err(|error| {
        format!("droits CAP_BPF, CAP_NET_ADMIN et CAP_PERFMON nécessaires : {error}")
    })?;
    let rules = options.list.as_deref().map(store::read).unwrap_or_default();
    println!("netscoped : prêt, aucun filtre actif");
    let mut service = Service {
        engine: engine::Engine::new(kernel::Bpf::default(), rules),
        observer: Observer::new(options.history.is_some()),
        recorder: options.history.clone().map(|path| Recorder::new(path, server::now())),
        list: options.list.clone(),
        unsaved: false,
    };
    let result = server::serve(&listener, &stop, options.user, &mut service);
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
    let Some(options) = options() else {
        eprintln!("netscoped : option incorrecte ; essayez « netscoped --help »");
        return ExitCode::from(2);
    };
    match run(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netscoped : {error}");
            ExitCode::FAILURE
        }
    }
}
