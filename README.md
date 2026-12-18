# netmon

A small home network monitor for macOS. Every 10 seconds it probes each layer of your connection separately, so when the internet "goes down" you can tell *which* layer broke: the router, the ISP link, DNS, or new TCP/HTTPS connections.

It was built to chase a mesh router that kept forwarding pings and answering DNS while silently refusing new connections. I was tired of having to troubleshoot the home network for my family and friends, so I built this tool to run and collect data that I could feed to any AI tool and figure out any issues and fixes. It has saved me several times to get to the root cause of "My Internet isn't working".

As I continue to troubleshoot different networks, I'll continue to add on to its capabilities and devices it can interrogate.

## What it checks

Each cycle runs these in parallel:

1. **Default gateway ping** — is the router alive on the LAN?
2. **Extra LAN hosts** (mesh satellites, NAS) — is the mesh / switching alive?
3. **First ISP hop** — is the WAN link alive?
4. **Public IPs** (1.1.1.1, 8.8.8.8, 9.9.9.9) — is routing to the internet alive?
5. **DNS** via the router and direct — is it only the router's DNS proxy?
6. **HTTPS** to two sites, plus a bare **TCP :443** connect — do real connections work?
7. **Watched devices** (optional) — do specific Wi-Fi clients, like a TV or a laptop, stay reachable? Plus a scan for clients stuck on a self-assigned `169.254.x.x` address, which means they joined Wi-Fi but never got a DHCP lease.
8. **TP-Link Deco mesh** (optional, needs the Deco password) — which node and band each client is on, and whether each radio on the main Deco is finishing Wi-Fi handshakes. A radio that keeps starting handshakes and finishing none drops every client that tries it, while the internet tests from a wired Mac look perfect.

The result is classified into one state per cycle, lowest broken layer first:
`NO_ROUTE`, `LAN_DOWN`, `WAN_DOWN`, `DNS_DOWN`, `DNS_ROUTER_DOWN`, `TCP_FAIL`, `HTTP_FAIL`, `DEGRADED`, `OK`.

Two bad cycles open an incident; three good cycles close it. At the start and end of each incident netmon saves a snapshot (DHCP lease, routes, resolvers, ARP table, digs, curl stage timings, traceroute) to `incidents/`.

## Web Dashboard

An optional local web dashboard (`web/`) runs on your Mac alongside `netmon` — 100% self-contained on your LAN (no external CDNs, so it still loads during an outage). It adapts from a **Signal NOC Console** on desktop to a **Calm Home Utility** layout on your phone.

```bash
bash web/install-web.sh
# Open http://127.0.0.1:8088 (or http://<mac-hostname>.local:8088 on your phone)
```

### Status — Probe Pipeline, Deco Mesh & 24h Fiber Bandwidth
![netmon Status dashboard on desktop](docs/screenshots/status-desktop.png)

### Network Devices — IEEE MAC Vendor Lookup & Multi-Protocol Discovery
![netmon Devices inventory on desktop](docs/screenshots/devices-desktop.png)

### History — Daily/Weekly Bandwidth & Time-of-Day Averages
![netmon History and bandwidth charts on desktop](docs/screenshots/history-desktop.png)

### Mobile View — Calm Home Utility
<img src="docs/screenshots/status-mobile.png" alt="netmon Status dashboard on phone" width="320" />

## Install

Requires macOS (uses BSD `ping`/`route`/`ipconfig`). No sudo, no dependencies.

```bash
git clone https://github.com/grabowskit/netmon.git ~/dev/netmon
cd ~/dev/netmon
cp netmon.conf.example netmon.conf   # then edit for your network
bash install.sh
```

Don't put it under Desktop, Documents or Downloads: macOS blocks background agents from reading those folders.

`install.sh` registers a per-user launchd agent (`local.netmon`) that starts at login and restarts if it dies. Rerun it after changing the config. `uninstall.sh` removes the agent and leaves your logs.

**Make sure macOS lets it start at login.** macOS can block login agents under System Settings > General > Login Items & Extensions > *Allow in the Background*. netmon shows up there as **caffeinate** (or "Unknown Developer"). If that switch is off, netmon runs until the next reboot or logout and then stays stopped. `install.sh` warns you when it's blocked. A macOS update can turn it back off, so check that list after upgrading. To confirm netmon is running, use `launchctl print gui/$(id -u)/local.netmon | grep state`.

## Configuration

All settings live in `netmon.conf`, which is **gitignored** so your IPs and network layout never get committed. `netmon.conf.example` documents every option with placeholder values. Every setting is optional.

Tip: the config is a plain shell file, so it's easy to hand to an AI assistant along with a description of your network ("I have a mesh with two satellites at ... and my ISP gateway is ...") and have it fill in the values.

## Output

- `logs/events.log` — outage start/change/end, LAN host down/up, sampling gaps, public IP changes
- `logs/netmon-YYYY-MM-DD-v2.csv` — one row per cycle with every probe's result
- `incidents/` — snapshots taken at each incident's start and recovery
- `logs/devices-YYYY-MM-DD.csv` — one row per watched device per cycle (only if `WATCH_DEVICES` is set)

With `DECO_PASSWORD` set, `deco.py --poll` also writes `logs/deco-clients-YYYY-MM-DD.csv` and `logs/deco-wifi-YYYY-MM-DD.csv`. Run `python3 deco.py` to list the mesh nodes and the clients on each, or `python3 deco.py --log` to print the main Deco's system log. It uses the Deco's undocumented local web API (no packages needed), so a firmware update can break it. Tested on Deco XE75, firmware 1.5.0.

Run `bash report.sh` (or `bash report.sh 2026-12-17`) for a one-day summary: each watched device's reachability, drop count and drop times, plus the day's outage, device and self-assigned-address events. Watched devices are logged only; they never open an outage, since a sleeping phone isn't one.

All three are gitignored.

## License

MIT
