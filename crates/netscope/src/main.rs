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

use netscope_proto::Request;

const HELP: &str = "\
NetScope : ce que fait le réseau de cette machine.

Utilisation : netscope [COMMANDE]

  (rien)            écran interactif
  debit [--json]    débit de chaque carte, mesuré pendant une seconde

  programmes [--json]        qui utilise le réseau, mesuré pendant une seconde
  filtre [--json]            état du filtre
  bloquer ADRESSE CARTE      ne plus recevoir de cette adresse, à l'essai 15 s
  confirmer                  garder le filtre à l'essai
  secours                    retirer tous les filtres

  --help            cette aide
  --version         version

Code de sortie : 0 succès, 1 erreur, 2 usage, 3 résultat incomplet.
";

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Option<Vec<&str>> = arguments.iter().map(|word| word.to_str()).collect();
    let result = match words.as_deref() {
        Some([]) => ui::run().map(|()| true),
        Some(["debit"]) => report::rates(false),
        Some(["debit", "--json"]) => report::rates(true),
        Some(["programmes"]) => report::programs(false),
        Some(["programmes", "--json"]) => report::programs(true),
        Some(["filtre"]) => report::filter(&Request::Status {}, false),
        Some(["filtre", "--json"]) => report::filter(&Request::Status {}, true),
        Some(["bloquer", address, card]) => match address.parse() {
            Ok(address) => {
                report::filter(&Request::Block { address, card: (*card).to_owned() }, false)
            }
            Err(_) => Err(io::Error::other("adresse IP incorrecte")),
        },
        Some(["confirmer"]) => report::confirm(),
        Some(["secours"]) => report::rescue(),
        Some(["--help" | "-h"]) => io::stdout().write_all(HELP.as_bytes()).map(|()| true),
        Some(["--version"]) => {
            writeln!(io::stdout(), "netscope {}", env!("CARGO_PKG_VERSION")).map(|()| true)
        }
        _ => {
            eprintln!("netscope : commande inconnue ; essayez « netscope --help »");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("netscope : liste incomplète, il manque des éléments");
            ExitCode::from(3)
        }
        Err(error) => {
            eprintln!("netscope : {error}");
            ExitCode::FAILURE
        }
    }
}
