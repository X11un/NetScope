//! Does the connection work, and if not, where does it stop?

use std::net::IpAddr;
use std::thread;
use std::time::{Duration, Instant};

use crate::link::{self, State};
use crate::netlink::Error;
use crate::probe::{self, Dns};
use crate::route;

/// Two operators, so that a failure of one is not taken for ours.
const TARGETS_V4: [&str; 2] = ["1.1.1.1", "9.9.9.9"];
const TARGETS_V6: [&str; 2] = ["2606:4700:4700::1111", "2620:fe::fe"];
/// Told on the page.
pub const CONTACTED: &str = "Cloudflare (1.1.1.1) et Quad9 (9.9.9.9)";
const HTTPS: u16 = 443;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// Already escaped.
    pub name: String,
    pub state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    Answers(Duration),
    /// It ignores pings, but it is on the local network.
    Present,
    Absent,
    /// No answer, and the kernel does not know.
    Silent,
}

/// The way to the Internet in IPv4 or IPv6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way {
    pub card: Card,
    /// None for a card that needs none, as most VPN.
    pub gateway: Option<(IpAddr, Gateway)>,
    pub internet: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The real cards, or all of them if there is none.
    pub cards: Vec<Card>,
    pub v4: Option<Way>,
    pub v6: Option<Way>,
    /// The servers in the order programs ask them, up to the first that works.
    pub dns: Vec<(String, Dns)>,
}

fn check_gateway(address: IpAddr, card: u32) -> Gateway {
    let start = Instant::now();
    let (time, there) = thread::scope(|scope| {
        let there = scope.spawn(|| probe::is_there(address, card));
        (probe::ping(address, card), there.join().unwrap_or(false))
    });
    match time {
        Some(time) => Gateway::Answers(time),
        None if there => Gateway::Present,
        None => match route::is_present(card, address, start) {
            Some(true) => Gateway::Present,
            Some(false) => Gateway::Absent,
            None => Gateway::Silent,
        },
    }
}

fn check_way(targets: [&str; 2], links: &[link::Link]) -> Result<Option<Way>, Error> {
    let targets = targets.map(|text| text.parse::<IpAddr>().ok());
    let Some(first) = targets[0] else { return Ok(None) };
    let Some((index, gateway)) = route::towards(first)? else { return Ok(None) };
    let card = links.iter().find(|link| link.index == index).map_or_else(
        || Card { name: format!("carte {index}"), state: State::Connected },
        |link| Card { name: link.name.clone(), state: link.state },
    );
    Ok(thread::scope(|scope| {
        let gateway = gateway.map(|address| {
            let check = scope.spawn(move || check_gateway(address, index));
            (address, check)
        });
        // Some networks stop pings, others only let the web through.
        let checks: Vec<_> = targets
            .into_iter()
            .flatten()
            .flat_map(|target| {
                [
                    scope.spawn(move || probe::ping(target, 0)),
                    scope.spawn(move || probe::reach(target, HTTPS)),
                ]
            })
            .collect();
        let internet = checks.into_iter().filter_map(|check| check.join().ok().flatten()).min();
        let gateway =
            gateway.map(|(address, check)| (address, check.join().unwrap_or(Gateway::Silent)));
        Some(Way { card, gateway, internet })
    }))
}

fn check_dns() -> Vec<(String, Dns)> {
    let mut results = Vec::new();
    for server in route::name_servers() {
        let result = probe::dns(&server);
        results.push((server, result));
        if let Dns::Answers(_) = result {
            break;
        }
    }
    results
}

/// Takes a few seconds at most.
pub fn run() -> Result<Report, String> {
    let links = link::read().map_err(|error| error.to_string())?.list;
    let cards = link::real(&links)
        .into_iter()
        .map(|link| Card { name: link.name.clone(), state: link.state })
        .collect();
    thread::scope(|scope| {
        let v4 = scope.spawn(|| check_way(TARGETS_V4, &links));
        let v6 = scope.spawn(|| check_way(TARGETS_V6, &links));
        let dns = scope.spawn(check_dns);
        let way = |result: thread::Result<Result<Option<Way>, Error>>| {
            result.map_err(|_| "essai interrompu".to_owned())?.map_err(|error| error.to_string())
        };
        Ok(Report {
            cards,
            v4: way(v4.join())?,
            v6: way(v6.join())?,
            dns: dns.join().map_err(|_| "essai interrompu".to_owned())?,
        })
    })
}

/// Of one line of the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Good,
    /// Imperfect, but not the failure.
    Doubt,
    Failure,
    /// Not tried, or without meaning here.
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Explanation {
    pub mark: Mark,
    pub verdict: String,
    pub advice: Vec<&'static str>,
    pub rows: Vec<Row>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub mark: Mark,
    /// Of the chain, from the card to the names.
    pub link: &'static str,
    pub subject: String,
    /// Can be empty.
    pub state: String,
}

fn milliseconds(time: Duration) -> String {
    let value = time.as_secs_f64() * 1000.0;
    if value < 0.05 {
        return "moins de 0,1 ms".into();
    }
    let decimals = usize::from(value < 9.95);
    format!("{value:.decimals$} ms").replace('.', ",")
}

fn row(link: &'static str, subject: &str, (mark, state): (Mark, String)) -> Row {
    Row { mark, link, subject: subject.into(), state }
}

fn describe_card(card: &Card) -> (Mark, String) {
    let (mark, state) = match card.state {
        State::Connected => (Mark::Good, "connectée"),
        State::NoSignal => (Mark::Failure, "sans signal"),
        State::Disabled => (Mark::Failure, "désactivée"),
    };
    (mark, state.into())
}

fn describe_gateway(gateway: Gateway, internet: bool) -> (Mark, String) {
    match gateway {
        Gateway::Answers(time) => (Mark::Good, format!("répond en {}", milliseconds(time))),
        Gateway::Present => (Mark::Good, "présente, ignore les pings".into()),
        // The Internet answers through it: it works.
        Gateway::Absent | Gateway::Silent if internet => (Mark::Good, "ignore les pings".into()),
        Gateway::Absent => (Mark::Failure, "absente du réseau local".into()),
        Gateway::Silent => (Mark::Doubt, "ne répond pas".into()),
    }
}

fn describe_dns(dns: Dns) -> (Mark, String) {
    match dns {
        Dns::Answers(time) => (Mark::Good, format!("répond en {}", milliseconds(time))),
        Dns::Fails(code) => (Mark::Failure, format!("répond, mais ne trouve rien (code {code})")),
        Dns::Silent => (Mark::Failure, "ne répond pas".into()),
    }
}

/// Where it stops: the first link of the chain that is broken.
fn find_failure(report: &Report) -> (Mark, String, Vec<&'static str>) {
    let ways = || [&report.v4, &report.v6].into_iter().flatten();
    let internet = ways().any(|way| way.internet.is_some());
    let dns = report.dns.iter().any(|(_, dns)| matches!(dns, Dns::Answers(_)));
    let failure = |text: String, advice| (Mark::Failure, text, advice);
    if internet {
        if !dns {
            return failure(
                "Panne : le DNS. Internet répond, mais pas la recherche des noms.".into(),
                vec!["Les sites semblent en panne. Essayez un autre serveur DNS."],
            );
        }
        let broken = |way: &Option<Way>| way.as_ref().is_some_and(|way| way.internet.is_none());
        for (way, name) in [(&report.v4, "IPv4"), (&report.v6, "IPv6")] {
            if broken(way) {
                return (
                    Mark::Doubt,
                    format!("La connexion marche, mais pas en {name}."),
                    vec!["Certains sites peuvent être lents ou inaccessibles."],
                );
            }
        }
        return (Mark::Good, "Votre connexion marche.".into(), vec![]);
    }

    // The card of the way, or any card if there is no way.
    let mut used: Vec<&Card> = ways().map(|way| &way.card).collect();
    if used.is_empty() {
        used = report.cards.iter().collect();
    }
    if !used.iter().any(|card| card.state == State::Connected) {
        let disabled = used.iter().all(|card| card.state == State::Disabled);
        return failure(
            "Panne : la carte réseau. Aucune n'est connectée.".into(),
            vec![if disabled {
                "Activez la carte, ou le Wi-Fi."
            } else {
                "Vérifiez le câble, ou connectez-vous au Wi-Fi."
            }],
        );
    }
    if ways().next().is_none() {
        return failure(
            "Panne : aucune route vers Internet.".into(),
            vec!["La box n'a peut-être pas donné d'adresse (DHCP) : reconnectez la carte."],
        );
    }
    let blocked = if dns {
        vec!["Le DNS répond pourtant : ce réseau bloque peut-être ces essais."]
    } else {
        vec![]
    };
    let gateways = || ways().filter_map(|way| way.gateway.map(|(_, gateway)| gateway));
    if gateways().any(|gateway| matches!(gateway, Gateway::Answers(_) | Gateway::Present)) {
        let mut advice =
            vec!["La box est joignable, pas ce qu'il y a derrière : box ou opérateur."];
        advice.extend(blocked);
        return failure("Panne : Internet, après la passerelle.".into(), advice);
    }
    if gateways().any(|gateway| gateway == Gateway::Absent) {
        let mut advice = vec!["Vérifiez que la box est allumée, et le câble jusqu'à elle."];
        advice.extend(blocked);
        return failure("Panne : la passerelle ne répond pas.".into(), advice);
    }
    let mut advice = vec!["Impossible de dire si c'est la passerelle ou ce qu'il y a derrière."];
    advice.extend(blocked);
    failure("Panne : Internet ne répond pas.".into(), advice)
}

pub fn explain(report: &Report) -> Explanation {
    let (mark, verdict, advice) = find_failure(report);
    let mut rows = Vec::new();
    let ways = [("IPv4", &report.v4), ("IPv6", &report.v6)];

    let mut cards: Vec<&Card> = Vec::new();
    for (_, way) in &ways {
        if let Some(way) = way
            && !cards.contains(&&way.card)
        {
            cards.push(&way.card);
        }
    }
    if cards.is_empty() {
        cards = report.cards.iter().take(4).collect();
    }
    if cards.is_empty() {
        rows.push(row("Carte", "aucune", (Mark::Failure, String::new())));
    }
    rows.extend(cards.into_iter().map(|card| row("Carte", &card.name, describe_card(card))));

    for (_, way) in &ways {
        let Some(way) = way else { continue };
        rows.push(match way.gateway {
            Some((address, gateway)) => {
                let state = describe_gateway(gateway, way.internet.is_some());
                row("Passerelle", &address.to_string(), state)
            }
            None => row("Passerelle", "inutile", (Mark::Unknown, format!("sur {}", way.card.name))),
        });
    }
    if report.v4.is_none() && report.v6.is_none() {
        rows.push(row("Passerelle", "aucune", (Mark::Failure, String::new())));
    }

    for (name, way) in &ways {
        let state = match way.as_ref().map(|way| way.internet) {
            Some(Some(time)) => (Mark::Good, format!("répond en {}", milliseconds(time))),
            Some(None) => (Mark::Failure, "ne répond pas".into()),
            None => (Mark::Unknown, "absent".into()),
        };
        rows.push(row("Internet", name, state));
    }
    rows.extend(report.dns.iter().map(|(server, dns)| row("DNS", server, describe_dns(*dns))));
    Explanation { mark, verdict, advice, rows }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const FAST: Duration = Duration::from_micros(4200);

    fn card(state: State) -> Card {
        Card { name: "eno1".into(), state }
    }

    fn way(gateway: Gateway, internet: bool) -> Option<Way> {
        Some(Way {
            card: card(State::Connected),
            gateway: Some(("192.0.2.1".parse().unwrap(), gateway)),
            internet: internet.then_some(FAST),
        })
    }

    pub fn report(v4: Option<Way>, dns: Dns) -> Report {
        let cards = vec![card(State::Connected)];
        Report { cards, v4, v6: None, dns: vec![("192.0.2.53".into(), dns)] }
    }

    pub fn good() -> Report {
        report(way(Gateway::Answers(FAST), true), Dns::Answers(FAST))
    }

    fn verdict(report: &Report) -> String {
        explain(report).verdict
    }

    #[test]
    fn the_first_broken_link_is_named() {
        let silent = Dns::Silent;
        for (report, expected) in [
            (good(), "Votre connexion marche"),
            (report(way(Gateway::Answers(FAST), true), silent), "le DNS"),
            (report(way(Gateway::Answers(FAST), true), Dns::Fails(2)), "le DNS"),
            (report(way(Gateway::Answers(FAST), false), silent), "après la passerelle"),
            (report(way(Gateway::Present, false), silent), "après la passerelle"),
            (report(way(Gateway::Absent, false), silent), "la passerelle ne répond pas"),
            (report(way(Gateway::Silent, false), silent), "Internet ne répond pas"),
            (report(None, silent), "aucune route"),
        ] {
            assert!(verdict(&report).contains(expected), "{expected}: {}", verdict(&report));
        }
        let mut unplugged = report(None, silent);
        for state in [State::NoSignal, State::Disabled] {
            unplugged.cards = vec![card(state)];
            assert!(verdict(&unplugged).contains("la carte"));
        }
        // The route often outlives the cable for a few seconds.
        let mut unplugged = report(way(Gateway::Absent, false), silent);
        unplugged.v4.as_mut().unwrap().card.state = State::NoSignal;
        assert!(verdict(&unplugged).contains("la carte"));
        unplugged.cards.clear();
        unplugged.v4 = None;
        assert!(verdict(&unplugged).contains("la carte"));
    }

    #[test]
    fn a_gateway_that_ignores_pings_is_not_a_failure() {
        for gateway in [Gateway::Absent, Gateway::Silent, Gateway::Present] {
            let explanation = explain(&report(way(gateway, true), Dns::Answers(FAST)));
            assert_eq!(explanation.mark, Mark::Good);
            assert!(explanation.rows.iter().all(|row| row.mark != Mark::Failure));
        }
    }

    #[test]
    fn only_one_family_down_is_a_doubt_and_none_is_normal() {
        let mut report = good();
        assert_eq!(explain(&report).mark, Mark::Good);
        report.v6 = way(Gateway::Present, false);
        let explanation = explain(&report);
        assert_eq!(explanation.mark, Mark::Doubt);
        assert!(explanation.verdict.contains("IPv6"));
    }

    /// For scripts/test-diagnosis.sh, which runs it in several networks.
    #[test]
    #[ignore = "contacts the network"]
    fn print_the_diagnosis() {
        let explanation = explain(&run().unwrap());
        println!("{} {}", explanation.verdict, explanation.advice.join(" "));
        for Row { mark, link, subject, state } in explanation.rows {
            println!("{mark:?} {link} {subject} {state}");
        }
    }
}
