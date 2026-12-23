//! NetScope: shows what the network of this machine does.

mod link;
mod netlink;
mod programs;
mod report;
mod service;
mod text;
mod traffic;
mod ui;

use std::io::{self, Write};
use std::process::ExitCode;

const HELP: &str = "\
NetScope : ce que fait le réseau de cette machine.

Utilisation : netscope [COMMANDE]

  (rien)                     écran interactif
  bloquer ADRESSE CARTE      ne plus recevoir de cette adresse, à l'essai 15 s
  secours                    retirer tous les filtres

  --help            cette aide
  --version         version

Code de sortie : 0 succès, 1 erreur, 2 usage.
";

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Option<Vec<&str>> = arguments.iter().map(|word| word.to_str()).collect();
    let result = match words.as_deref() {
        Some([]) => ui::run(),
        Some(["bloquer", address, card]) => match address.parse() {
            Ok(address) => report::block(address, card),
            Err(_) => Err(io::Error::other("adresse IP incorrecte")),
        },
        Some(["secours"]) => report::rescue(),
        Some(["--help" | "-h"]) => io::stdout().write_all(HELP.as_bytes()),
        Some(["--version"]) => {
            writeln!(io::stdout(), "netscope {}", env!("CARGO_PKG_VERSION"))
        }
        _ => {
            eprintln!("netscope : commande inconnue ; essayez « netscope --help »");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netscope : {error}");
            ExitCode::FAILURE
        }
    }
}
