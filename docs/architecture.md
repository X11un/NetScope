# Architecture and security

*[Version française](architecture.fr.md)*

## Two programs

```
netscope (interface, no privilege) ──Unix socket──► netscoped (service)
   │ rtnetlink: cards and counters                      │ libbpf
   ▼                                                    ▼
 kernel                                       XDP, tcx, LSM (filters), fexit (programs)
```

- `crates/netscope`: the screen, in French or in English (`lang.rs`), and the rescue
  command. It shows the traffic without the service. The log of the service is in French.
- `crates/netscoped`: `engine` holds the rules (trial, confirmation, cancellation) without
  any input or output; `kernel` puts the filters in place, with `traffic` (cards), `tables`
  and `deny` (programs); `observer` counts by program; `server` holds the socket; `history`
  keeps the history; `capture` copies frames; `names` learns the names of sites; `ports`
  tells who holds an open port; `store` writes the files; `privileges` gives up rights.
- `crates/netscope-proto`: the messages. One connection, one request, one answer, in JSON.
  The only exception: after the answer to a capture request, the frames follow on the
  connection.

The options (history, frames, names of sites, public IP) are kept by the service in
`/var/lib/netscope/options.json`, and are off at first. An older installation that already
had a history keeps it on.

libbpf-rs rather than Aya: the eBPF is written in C, for which libbpf is the reference, and
the crate contains its sources.

## Filters

| What is blocked | Where |
|---|---|
| what arrives on a card | XDP |
| what leaves a card | tcx, next to the programs of other tools |
| all network access of a program | BPF LSM: connecting, sending and receiving are refused |

For one card and one direction, a single eBPF program carries every filter, one bit each. A
packet takes two lookups, however many there are (32 at most). Adding a filter loads a new
program, which replaces the old one at once. Turning one off only changes a number in a
table: it does not depend on any loading.

1. A filter that is turned on is on trial for 15 s. Without a confirmation, the service
   removes it. The eBPF checks the time too: even if the service is frozen, the filter
   stops acting.
2. Once confirmed, it stays until it is turned off or the service stops.

Nothing is pinned in the kernel: if the service dies, the kernel removes everything.
Confirmed filters are written to `/var/lib/netscope/filtres.json`; at startup they come back
in the list, turned off. Restarting is therefore always a way out.

The port of a filter is the destination port: a port of this machine for what arrives, of
the other one for what leaves. Blocking ping does not block the rest of ICMP, which the
network needs.

**Rescue:** `netscope rescue`. If the service no longer answers:
`sudo pkill -KILL -x netscoped`.

### Recognizing a program

By the path of the file it runs. The block survives an update of the file, and also cuts
connections that are already open. It is not a prison:

- a copy of the file, elsewhere, is not blocked;
- blocking a script blocks its interpreter, so every script of `python3`, for example;
- another program started by the blocked one keeps the network;
- the loopback stays allowed: names are still resolved by `systemd-resolved`, and a local
  proxy can still be reached;
- Flatpak and containers have their own paths: `/app/bin/x` can mean two applications;
- only connecting, sending and receiving go through these checks: a path in the kernel that
  avoids them, such as `splice` when receiving, has not been tried.

## Who uses the network

eBPF programs sit at the exit of the network functions of the kernel, called by the program
that communicates: this is what identifies it, even if the connection is older than
NetScope. They count bytes and read no content. With the history, they stay loaded; without
it, they are loaded at the first request and removed after 10 s without one.

- The total is lower than the one of the card: no headers, no retransmissions.
- Not counted: the loopback, and what the kernel forwards by itself (routing, virtual
  machines, WireGuard).
- A program chooses its name; the file it runs is shown when it differs.
- The port shown is the smaller of the two, nearly always the one of the service.
- At most 8192 exchanges are followed and 1024 sent. Beyond that, the list is said to be
  incomplete.

### History

Every 10 s, the service adds the new bytes to the total of the hour (24 kept) and of the day
(30 kept, in UTC) of each program. A program is a name, a file and a kind of user. No
address, no content. `/var/lib/netscope/historique.json` is written every 5 minutes and at
the stop: a power cut loses these 5 minutes at most.

- 512 programs at most; the next ones are added up apart, and the page says so. A program
  that keeps changing its name therefore cannot push the others out.
- "new": first used less than 24 h ago. Nothing is reported on the first day. An update that
  changes the path of the file makes a new program.
- A clock far in the future erases what then looks too old.

Cost measured in a virtual machine, between two virtual networks: about 0.7 µs more for each
TCP send of 1000 bytes, and a difference close to the noise for each send of 64 kB.

### Open ports

The interface reads the list in `/proc/net`, without privilege. The service adds the
programs, with an eBPF iterator that goes through open files: it only runs while it is read,
every 2 s, when this view is shown.

- "all cards" means that the program accepts everyone. A firewall can prevent it: NetScope
  does not read the rules of `firewalld`.
- "unknown program": no service, a port held by the kernel, or a program already gone.
- The full path is only known for the programs of the user; otherwise, the name of the file.
- Containers have their own ports, which do not appear.
- 2048 ports at most, and as many answers from the service; beyond that, the page says so.

### A program that hides

Ten discreet ways to send data were tried; each one is seen, to the byte, and blocked: false
name, deleted file, `io_uring`, `sendfile`, very short process, MPTCP, kTLS, data in pings,
unknown protocol, raw frames.

For the rest, the page compares the bytes of the cards with those of the programs. "Without
a known program" reports a gap that lasts: virtual machine, connection sharing, kernel, or
hidden program. A gap under about 80 kB/s is not reported.

These stay invisible, or are attributed to another program:

- a program that goes through another one: DNS through `systemd-resolved`, a remote-controlled
  browser, a local proxy. The other one appears;
- code injected into a legitimate program: it carries its name and its file;
- a malicious kernel module or root, which can deceive any tool on the machine. Only a
  measurement made elsewhere, on the router for example, would show it.

## Frames

Two tcx programs, one for each direction, copy each frame to the service without changing it.
They are loaded when the capture starts and removed when it ends: `space` key, option turned
off, or interface closed, even abruptly. The service needs no further right. The interface
decodes the frames and writes the file, readable by the user alone.

- One capture at a time, on one card. 1536 bytes are kept for each frame; the real size is
  noted.
- 50,000 frames or 64 MB in memory; the oldest are forgotten, and the page says so.
- At high speed, frames are missed; they are counted and shown. For a complete capture at
  several Gbit/s, `tcpdump` writes straight to the disk.
- The kernel joins and splits large sends: a frame shown can be larger than those on the
  cable.
- What a NetScope filter blocks, in either direction, does not appear.

The display filters follow the syntax of Wireshark, for the most useful fields. An unknown
word is refused with an explanation. `tls` and `http` recognize the start of a message: the
rest, in the next frames, is only `tcp`. `quic` means UDP 443.

## Names of sites

Two eBPF programs, on the root control group, copy two kinds of packets to the service: DNS
answers, and the start of an encrypted connection (TCP 443), where the name of the site can
still be read. They let everything through, and are added to those of other tools. A reverse
lookup would have given the name of the hosting company, and told the DNS server.

- 2048 addresses, 3 names each; the oldest are forgotten. In memory only.
- "(+1)": this address has had another name. Many sites share an address, and the name shown
  is the last one seen: a hint, not a proof.
- A name with anything other than letters, digits, `-`, `_` and `.` is refused.
- There is no name if the DNS is encrypted or goes through TCP, and the connection also hides
  its own (ECH) or does not use TCP (QUIC); nor for a connection older than the option.

Cost measured in a virtual machine: less than 0.1 µs for each packet.

## Diagnosis

It follows the chain and names the first broken link: card, gateway, Internet, DNS.

- The route is the one the kernel would really take, asked for this address: right with a VPN
  too.
- Internet: ping and TCP connection (443) to two operators. One answer is enough.
- Gateway: ping and TCP connection (80), even refused. Otherwise, the neighbour table, but
  only for a proof obtained during the test: the kernel still believes in a router that has
  just disappeared.
- DNS: a name made up for each test, so that no cache answers instead of the network. "This
  name does not exist" is the right answer.

Limits: a hotel portal that answers instead of the Internet is not recognized; a network that
only allows its own proxy is said to be down; a NetScope filter can distort the test, and the
page says so.

## Protections

| Risk | Protection |
|---|---|
| Request from another user | identity given by the kernel; only root and the uid of `--uid` |
| Malformed or too long request | strict JSON, 4096 bytes, refused without details |
| Slow or silent client | 2 s each, 16 at most, waiting does not block |
| Confirming another filter than the one shown | the confirmation carries its number |
| Flaw in the service | only `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`, with no way back |
| XDP program of another tool | refusal; the attachment used cannot replace it |
| tcx program of another tool | it stays in place; the one of NetScope is added before it |
| Hijacked service | its own user (`DynamicUser`), no access to `/home` nor to the Internet, limited system calls (`systemd/netscoped.service`) |
| Damaged saved list | set aside; the service starts with an empty list |
| Malformed packet | it passes: the filter only cuts what was asked |

## Limits

- Any program of the allowed user can command the service, and see the exchanges of all users.
- The Frames option shows the allowed user, and so all of their programs, the unencrypted
  content of the exchanges of the whole machine. Any of these programs can also turn it on.
- The Names of sites option shows them the sites visited by all users, as long as the service
  runs.
- The history shows the allowed user the network activity of every program of the machine, for
  30 days. The file can only be read by the service and root.
- `CAP_PERFMON`, needed for the programs, allows reading the memory of the kernel. It is the
  strongest right of the service.
- A source address can be forged: blocking an address does not authenticate anyone.
- An address seen through a tunnel (VPN, PPPoE) is not recognized, and the card of a VPN cannot
  be filtered: Ethernet and Wi-Fi only.
- The fragments of a packet, after the first one, have no port: a port filter lets them
  through.
- Generic XDP, for drivers without native support such as `r8169`: the packet is refused after
  the driver. Same result, more processor time for each packet; this cost has not been measured.
