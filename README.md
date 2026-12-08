# netmon

A small home network monitor for macOS. Every 10 seconds it probes each layer of your connection separately, so when the internet "goes down" you can tell *which* layer broke: the router, the ISP link, DNS, or new TCP/HTTPS connections.

It was built to chase a mesh router that kept forwarding pings and answering DNS while silently refusing new connections. The router's app said everything looked fine; netmon showed otherwise.

## What it checks

Each cycle runs these in parallel:

1. **Default gateway ping** — is the router alive on the LAN?
2. **Extra LAN hosts** (mesh satellites, NAS) — is the mesh / switching alive?
3. **First ISP hop** — is the WAN link alive?
4. **Public IPs** (1.1.1.1, 8.8.8.8, 9.9.9.9) — is routing to the internet alive?
5. **DNS** via the router and direct — is it only the router's DNS proxy?
6. **HTTPS** to two sites, plus a bare **TCP :443** connect — do real connections work?

The result is classified into one state per cycle, lowest broken layer first:
`NO_ROUTE`, `LAN_DOWN`, `WAN_DOWN`, `DNS_DOWN`, `DNS_ROUTER_DOWN`, `TCP_FAIL`, `HTTP_FAIL`, `DEGRADED`, `OK`.

Two bad cycles open an incident; three good cycles close it. At the start and end of each incident netmon saves a snapshot (DHCP lease, routes, resolvers, ARP table, digs, curl stage timings, traceroute) to `incidents/`.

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

## Configuration

All settings live in `netmon.conf`, which is **gitignored** so your IPs and network layout never get committed. `netmon.conf.example` documents every option with placeholder values. Every setting is optional.

Tip: the config is a plain shell file, so it's easy to hand to an AI assistant along with a description of your network ("I have a mesh with two satellites at ... and my ISP gateway is ...") and have it fill in the values.

## Output

- `logs/events.log` — outage start/change/end, LAN host down/up, sampling gaps, public IP changes
- `logs/netmon-YYYY-MM-DD-v2.csv` — one row per cycle with every probe's result
- `incidents/` — snapshots taken at each incident's start and recovery

All three are gitignored.

## License

MIT
