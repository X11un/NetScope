# NetScope

See what the network of your Linux machine is doing, live, in a terminal. Find
out which program is talking, and to whom. Block it if you want to.

*[Version française](README.fr.md)*

```
╭ Programs ─────────────────────────────────────────────────── ▲ 1 new in 24 h ╮
│ ▌ firefox                                    ▂▅▇▆█  ↓  5.5 MB/s  ↑ 42.1 kB/s │
│   backup.py (python3.14)  new                   ▃▆  ↓  1.2 kB/s  ↑  2.3 MB/s │
│   systemd-resolve  system                           ↓         0  ↑         0 │
╰──────────────────────────────────────────────────────────────────────────────╯
╭ firefox ──────────────────────────────────────────────────────── 3 processes ╮
│ File     /usr/lib64/firefox/firefox                                          │
│ Traffic  ↓ 515 MB  ↑ 3.6 MB                                                  │
│                                                                              │
│ video.example.com  192.0.2.10 tcp 443               ↓  5.4 MB/s  ↑ 41.0 kB/s │
│ www.example.org  2001:db8::1 udp 443                ↓ 88.3 kB/s  ↑  1.1 kB/s │
╰──────────────────────────────────────────────────────────────────────────────╯
```

*An illustration, with made-up data.*

## What it does

| Page | What it shows or does |
|---|---|
| **Home** | Traffic of each network card, with a graph of the last minutes |
| **Programs** | Which programs use the network, how much, and with which addresses; open ports and who holds them; up to 30 days of history |
| **Filters** | Block an address, a network, a port, a protocol, or all network access of a program |
| **Network** | Cards, addresses, gateways, DNS servers and routes |
| **Diagnosis** | Whether the connection works and, if not, where it stops: card, gateway, Internet or DNS |
| **Frames** | Each packet as it passes, with filters written as in Wireshark, and export to `.pcap` (optional) |

The screen is in English or in French, has four themes, and works with the
keyboard or the mouse, from 80×24.

## Safe by design

- **A new filter cancels itself after 15 seconds** unless you confirm it. If you
  cut your own connection, wait.
- Every filter is off when the service starts: rebooting always gets you out.
- One command turns everything off: `netscope rescue`.
- The interface runs without any privilege. Only a small service talks to the
  kernel, with three capabilities instead of full root rights.
- It never replaces the XDP or tc program of another tool, and does not touch
  `firewalld`.
- Everything stays on your machine. What goes out is listed
  [below](#what-contacts-the-internet).

NetScope is a young personal project, tested on one machine and in virtual
machines. It is not a replacement for a firewall: read the
[limits](docs/architecture.md#limits) before you rely on it.

## Requirements

- Linux on x86-64, with systemd. Developed on Fedora 44, kernel 7.3; nothing
  else has been tested. Blocking what leaves and capturing frames need `tcx`,
  so at least Linux 6.6.
- Blocking a *program* needs BPF LSM: `bpf` must appear in
  `/sys/kernel/security/lsm`. The rest works without it.
- To build: Rust 1.99 or later, `clang`, `make`, a C compiler, and the headers of
  libelf and zlib. On Fedora:

```
sudo dnf install clang gcc make elfutils-libelf-devel zlib-ng-compat-devel
```

## Try it without installing

```
cargo build --release
./target/release/netscope
```

Without the service, traffic by card, Network and Diagnosis already work.

## Install

```
cargo build --release
sudo scripts/install.sh
netscope
```

This copies two programs to `/usr/local/bin` and installs the `netscoped`
service, started at boot. No filter is active, every option is off, and only you
and root can command the service. The screen starts in French: to change it,
press `o`, then choose `Langue / Language`.

Run the same commands to update. To remove everything, including filters,
options and history: `sudo scripts/uninstall.sh`. Your display settings stay in
`~/.config/netscope`.

## Use

Press `?` to see every key. The most useful ones:

| Key | Action |
|---|---|
| `1` to `6`, `←→` | change page |
| `↑↓` | choose a row |
| `b` | in Programs, block the selected program or open port |
| `p` | in Programs, switch between now, open ports and history |
| `n` | in Filters, new filter |
| `Enter` / `space` / `Del` | keep, turn on or off, delete a filter |
| `x` | in Filters, turn every filter off |
| `o` | settings: options, language, theme, frames folder |
| `q` | quit |

**In case of trouble**

| Command | Effect |
|---|---|
| `netscope rescue` | turn every filter off (`netscope secours` does the same) |
| `sudo pkill -KILL -x netscoped` | the same if the service no longer answers: it comes back with every filter off |

## Options

All are off after the installation. Press `o` to turn them on.

- **History of programs**: 30 days, on this machine only. For each program, its
  file and its bytes by hour and by day; never addresses nor content. Turning it
  off erases it.
- **Frames**: shows each packet of a card, content included. Nothing is written to
  disk until you press `s`. The file holds everything that is not encrypted: read
  it before you share it.
- **Names of sites**: shows `www.example.com` next to an address. Names are read in
  the traffic that passes: nothing is asked to the Internet, nothing is written
  to disk.
- **Public IP**: in the Network page.

## What contacts the Internet

- The Diagnosis page, only while it is shown: Cloudflare (1.1.1.1), Quad9
  (9.9.9.9) and your own DNS server, every 10 seconds.
- The Public IP option, only while the Network page is shown: Cloudflare, once a
  minute.

Nothing else.

## How it works

`netscope`, the interface, is written in Rust with
[ratatui](https://ratatui.rs). It talks through a local socket to `netscoped`,
the service, which loads small eBPF programs written in C into the kernel:

| Task | eBPF |
|---|---|
| block what arrives | XDP |
| block what leaves, copy frames | tcx |
| block a program | BPF LSM |
| count the traffic of programs | fexit |
| read the names of sites | cgroup_skb |

The details, the security model and the known limits are in
[docs/architecture.md](docs/architecture.md).

```
crates/netscope         the interface
crates/netscoped        the service, and its eBPF programs in bpf/
crates/netscope-proto   the messages between them
```

Tests need neither root nor the service: `cargo test`. They do not load the eBPF
programs.

## License

[MIT](LICENSE). The eBPF programs in `crates/netscoped/bpf` are available under
MIT or GPL-2.0-only, at your choice.
