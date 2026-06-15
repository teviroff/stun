# Stun

Linux-specific utility for process- and host-based network routing

## Features

- Monitoring of processes and connections through eBPF
- Host resolution handling through local DNS resolver
- Configuration through Rust code
- IPv4 and IPv6 support
- Cargo features to minimize overhead of unused functionality

## Installation

> You must have Rust toolchain to build project and install its dependencies

Firstly you need to clone the repo to your machine by running:

```bash
git clone https://github.com/teviroff/stun
```

Then `cd` into cloned directory and create new binary crate that will contain your logic for routing:

```bash
cd stun && cargo new exe --name stun-daemon
```

Inside `./exe/src/main.rs` write your logic for routing by using public library APIs.

After that you will need to build your binary crate and run it with root privileges:

```bash
cd exe && cargo build && sudo ./target/debug/stun-daemon
```

It won't work as is, because it will wait for local `stun` DNS resolver to recieve host resolution events from. To proceed open second terminal window and run:

```bash
cd stun/dns && cargo build && sudo ./target/debug/stun-dns
```

Options for specifying `stun-dns` as system DNS resolver can vary, but for `systemd`-based distributions it will boil down to modifying your `/etc/systemd/resolved.conf` and running:

```bash
sudo systemctl restart systemd-resolved
```
