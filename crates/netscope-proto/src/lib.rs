//! Messages between the interface and the service.
//!
//! One connection carries one request and one response, each a line of JSON.

mod frame;
mod history;
mod rule;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub use frame::{FRAME_HEADER, Frame, Item, MAX_CAPTURED, missed, next_item};
pub use history::{History, KEPT_DAYS, KEPT_HOURS, MAX_PAST, Past, Usage};
pub use rule::{Direction, Kind, MAX_PATH, Network, Rule, RuleError, is_card_name};

pub const SOCKET: &str = "/run/netscope/netscoped.sock";
/// Longest request.
pub const MAX_LINE: usize = 4096;
/// Longest answer.
pub const MAX_ANSWER: usize = 4 * 1024 * 1024;
/// Most flows in an answer; the most recent ones are kept.
pub const MAX_FLOWS: usize = 1024;
/// Most addresses with a name, and most names for each.
pub const MAX_NAMED: usize = 2048;
pub const MAX_NAMES: usize = 3;
/// Most sockets in the answer about ports.
pub const MAX_PORTS: usize = 2048;
/// Users under this number belong to the system on Fedora.
pub const FIRST_HUMAN: u32 = 1000;
/// Most filters, on or off.
pub const MAX_FILTERS: usize = 32;
/// A new filter is cancelled after this time if nobody confirms it.
pub const TRIAL_SECONDS: u64 = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status {},
    /// Adds a filter and turns it on, on trial.
    Add {
        rule: Rule,
    },
    /// Turns a filter on again, on trial.
    Enable {
        id: u64,
    },
    /// Ends the trial: the filter stays.
    Confirm {
        id: u64,
    },
    Disable {
        id: u64,
    },
    /// Turns it off and forgets it.
    Delete {
        id: u64,
    },
    /// The rescue: turns everything off.
    DisableAll {},
    /// Which program uses the network. The first request starts the counting.
    Programs {},
    /// What each program exchanged in the last days.
    History {},
    /// Erases it, from the disk too.
    ForgetHistory {},
    /// Names of the addresses, if they changed since this revision.
    Names {
        known: u64,
    },
    /// Which processes wait for others.
    Ports {},
    /// Turns an option on or off. Off, the history is also erased.
    SetOption {
        option: Choice,
        on: bool,
    },
    /// The frames of a card, until the connection is closed: see `Item`.
    Capture {
        card: String,
    },
}

/// What is not in the basic tool. Everything is off until the user wants it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Totals of each program for 30 days.
    pub history: bool,
    /// Whether frames can be captured, with their content.
    pub capture: bool,
    /// Names of sites, read in what passes.
    pub names: bool,
    /// Whether the interface asks Cloudflare for the public address.
    pub public_address: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    History,
    Capture,
    Names,
    PublicAddress,
}

impl Options {
    pub fn get_mut(&mut self, choice: Choice) -> &mut bool {
        match choice {
            Choice::History => &mut self.history,
            Choice::Capture => &mut self.capture,
            Choice::Names => &mut self.names,
            Choice::PublicAddress => &mut self.public_address,
        }
    }

    pub fn has(mut self, choice: Choice) -> bool {
        *self.get_mut(choice)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    Programs(Programs),
    History(History),
    Names(Names),
    Ports(Vec<PortOwner>),
    /// Frames follow.
    Capturing,
    Refused(Refusal),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Oldest first.
    pub filters: Vec<Filter>,
    /// The service failed to write the list: it will be lost when it stops.
    pub unsaved: bool,
    #[serde(default)]
    pub options: Options,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filter {
    /// Never used again for another filter.
    pub id: u64,
    pub rule: Rule,
    /// For what arrives only.
    pub mode: Option<Mode>,
    pub state: State,
    /// Since it was last turned on: packets, or attempts of a program. Null if
    /// the kernel could not tell.
    pub blocked: Option<u64>,
}

/// Where the kernel runs a filter on what arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// In the driver of the card.
    Native,
    /// After the driver: same effect, more work for each packet.
    Generic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Trial { milliseconds_left: u64 },
    Confirmed,
    Off(Cause),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    Requested,
    NotConfirmed,
    /// Known from before the service started: it never turns one on by itself.
    Restarted,
    /// The kernel removed it, as when the card goes away.
    Lost,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Programs {
    /// When the counting started. Totals of another start cannot be compared.
    pub started: u64,
    /// When the totals were read, in milliseconds on the same monotonic clock.
    pub read: u64,
    pub flows: Vec<Flow>,
    /// Path of the file each process runs, when it is known.
    pub paths: Vec<ProgramPath>,
    /// False if some traffic is missing.
    pub complete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramPath {
    pub pid: u32,
    /// As in `Flow`.
    pub name: String,
    pub path: String,
}

/// What one process exchanged with one address. Loopback is left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub pid: u32,
    pub user: u32,
    /// Chosen by the program itself: to escape, and not to trust.
    pub name: String,
    /// Name of the file it runs; none for the kernel.
    pub executable: Option<String>,
    pub address: IpAddr,
    pub port: u16,
    pub protocol: Protocol,
    /// The port is the one of a service of this machine.
    pub served: bool,
    /// Bytes of content, without the headers of the packets.
    pub received: u64,
    pub sent: u64,
}

/// A process that holds a socket waiting for others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortOwner {
    /// As in /proc/net.
    pub inode: u64,
    pub pid: u32,
    pub user: u32,
    /// Of this machine.
    pub address: IpAddr,
    pub port: u16,
    /// Else TCP.
    pub udp: bool,
    /// Chosen by the program itself: to escape, and not to trust.
    pub name: String,
    /// Name of the file it runs; none for the kernel.
    pub executable: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    /// Changes with the list.
    pub revision: u64,
    /// None if the client has it already.
    pub list: Option<Vec<Named>>,
}

/// What an address was called lately, the last name first. Said by the network:
/// an indication, not a proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub address: IpAddr,
    pub names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    /// TCP over several paths at once.
    Mptcp,
    Ping,
    /// Packets that the program builds itself.
    Raw,
    /// Whole frames, handed to the card: the address is not known.
    Frame,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    NotAllowed,
    BadRequest,
    UnknownCard,
    /// Not an Ethernet or Wi-Fi card.
    UnsupportedCard,
    /// Another program already uses XDP on this card.
    CardInUse,
    TooManyFilters,
    /// The same rule is already in the list.
    AlreadyListed,
    UnknownFilter,
    NothingToConfirm,
    /// This kernel does not let eBPF decide for programs.
    NoProgramControl,
    /// This option is off.
    NoHistory,
    NoCapture,
    NoNames,
    /// Only one at a time.
    CaptureInUse,
    /// Details are in the journal of the service.
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_requests_are_understood() {
        let good = r#"{"request":"add","rule":{"traffic":{"direction":"in","card":"eno1",
            "network":"10.0.0.0/8","protocol":"tcp","port":22}}}"#;
        assert!(serde_json::from_str::<Request>(good).is_ok());
        for bad in [
            good.replace("10.0.0.0/8", "10.0.0.0/33"),
            good.replace("10.0.0.0/8", "example.org"),
            good.replace("\"tcp\"", "\"sctp\""),
            good.replace("22", "65536"),
            good.replace("\"port\"", "\"force\""),
            r#"{"request":"status","more":1}"#.into(),
            r#"{"request":"run"}"#.into(),
            r#"{"request":"status"} {"request":"status"}"#.into(),
            String::new(),
        ] {
            assert!(serde_json::from_str::<Request>(&bad).is_err(), "{bad}");
        }
    }
}
