//! Messages between the interface and the service.
//!
//! One connection carries one request and one response, each a line of JSON.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "/run/netscope/netscoped.sock";
/// Longest request.
pub const MAX_LINE: usize = 4096;
/// Longest answer.
pub const MAX_ANSWER: usize = 1024 * 1024;
/// Most flows in an answer; the most recent ones are kept.
pub const MAX_FLOWS: usize = 1024;
/// A new filter is cancelled after this time if nobody confirms it.
pub const TRIAL_SECONDS: u64 = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status {},
    /// Drops what `address` sends to this machine through `card`, on trial.
    Block {
        address: IpAddr,
        card: String,
    },
    /// Keeps the filter `id`. The number prevents confirming another filter
    /// than the one the user saw.
    Confirm {
        id: u64,
    },
    /// Removes every filter from the kernel.
    Disable {},
    /// Which program uses the network. The first request starts the counting.
    Programs {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    Programs(Programs),
    Refused(Refusal),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub filter: Option<Filter>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filter {
    pub id: u64,
    pub address: IpAddr,
    pub card: String,
    pub mode: Mode,
    pub state: State,
    /// Null if the kernel could not tell.
    pub blocked_packets: Option<u64>,
}

/// Where the kernel runs the filter.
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
    CardRemoved,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Programs {
    /// When the counting started. Totals of another start cannot be compared.
    pub started: u64,
    /// When the totals were read, in milliseconds on the same monotonic clock.
    pub read: u64,
    pub flows: Vec<Flow>,
    /// False if some traffic is missing.
    pub complete: bool,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    NotAllowed,
    BadRequest,
    BadAddress,
    UnknownCard,
    /// Another program already uses XDP on this card.
    CardInUse,
    FilterAlreadyOn,
    NothingToConfirm,
    /// Details are in the journal of the service.
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_requests_are_understood() {
        let good = r#"{"request":"block","address":"10.0.0.2","card":"eno1"}"#;
        assert!(serde_json::from_str::<Request>(good).is_ok());
        for bad in [
            r#"{"request":"block","address":"10.0.0.2/8","card":"eno1"}"#,
            r#"{"request":"block","address":"10.0.0.2"}"#,
            r#"{"request":"block","address":"10.0.0.2","card":"eno1","force":true}"#,
            r#"{"request":"status","more":1}"#,
            r#"{"request":"run"}"#,
            r#"{"request":"status"} {"request":"status"}"#,
            "",
        ] {
            assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
        }
    }
}
