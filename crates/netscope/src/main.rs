//! NetScope: shows what the network of this machine does.

mod capture;
mod decode;
mod diagnosis;
mod filter;
mod gap;
mod lang;
mod link;
mod names;
mod netlink;
mod ports;
mod probe;
mod programs;
mod rescue;
mod route;
mod service;
mod settings;
mod task;
mod text;
mod traffic;
mod ui;

use crate::lang::tr;
use std::io::{self, Write};
use std::process::ExitCode;

const FRENCH: &str = "\
NetScope : ce que fait le réseau de cette machine.

Utilisation : netscope [COMMANDE]

  (rien)                     écran interactif
  secours                    désactiver tous les filtres

  --help            cette aide
  --version         version

Code de sortie : 0 succès, 1 erreur, 2 usage.
";
const ENGLISH: &str = "\
NetScope: what the network of this machine does.

Usage: netscope [COMMAND]

  (none)                     interactive screen
  rescue                     turn every filter off

  --help            this help
  --version         version

Exit code: 0 success, 1 error, 2 usage.
";

fn main() -> ExitCode {
    lang::set(settings::Settings::read().language.unwrap_or_else(lang::of_system));
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Option<Vec<&str>> = arguments.iter().map(|word| word.to_str()).collect();
    let result = match words.as_deref() {
        Some([]) => ui::run(),
        Some(["secours" | "rescue"]) => rescue::run(),
        Some(["--help" | "-h"]) => io::stdout().write_all(tr(FRENCH, ENGLISH).as_bytes()),
        Some(["--version"]) => {
            writeln!(io::stdout(), "netscope {}", env!("CARGO_PKG_VERSION"))
        }
        _ => {
            eprintln!(
                "{}",
                tr(
                    "netscope : commande inconnue ; essayez « netscope --help »",
                    "netscope: unknown command; try \"netscope --help\""
                )
            );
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
