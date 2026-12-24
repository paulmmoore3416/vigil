<div align="center">

# Vigil

**Microsoft's endpoint-security toolbox, rebuilt for Linux in Rust.**

Process Explorer · Sysmon · Defender ASR · Sentinel · LAPS: five tools, one event schema, one console.

[Website & docs](https://paulmmoore3416.github.io/vigil/) ·
[Getting started](docs/guides/getting-started.md) ·
[Architecture](docs/architecture.md) ·
[Rule catalog](docs/reference/rule-catalog.md)

</div>

---

| Microsoft tool | Vigil component | What it does on Linux |
|---|---|---|
| Sysinternals **Process Explorer** | `vigil-top` | Terminal UI process tree with CPU/memory, open files, sockets, modules, environment (secrets masked) and ancestry. Flags suspicious processes (deleted or memfd binaries, execution from `/tmp`, masquerading names, rogue setuid). |
| Sysinternals **Sysmon** | `vigil-mon` | Kernel-fed telemetry: process exec/exit/credential changes (netlink proc connector), network connections and listeners (conntrack plus `/proc/net`), file create/modify/delete/rename on persistence paths (inotify plus fanotify), kernel-module loads. A TOML rule engine tags events with severity and MITRE ATT&CK. |
| Defender **Attack Surface Reduction** | `vigil-guard` | Exec-time allow/deny through fanotify permission events: blocks binaries in temp dirs and Downloads, browsers or mail clients spawning shells, web servers spawning shells, and hidden executables in `$HOME`. It has an audit mode, a replay against past events, a simulator and a 1-second break-glass. |
| Microsoft **Sentinel** | `vigil-sentinel` | A single-host SIEM. It ingests Vigil, NetGuard, Suricata EVE and CrowdSec into SQLite. A KQL-flavoured query language drives search. Correlation rules come in three types: single, threshold and multi-step sequence. Incidents have a lifecycle, IDS alerts are attributed to the local process that made the connection, and a web console and Prometheus `/metrics` are built in. |
| Windows **LAPS** | `vigil-laps` | Rotates local and service account passwords on a schedule. Each password is escrowed with age public-key encryption **before** it is applied, so the host can write escrow but never read it. Retrieval is audited and can trigger a rotation afterwards. |
| Defender **automated response** | `vigil-respond` | Containment: freezes or kills processes, quarantines files and blocks addresses. Runs dry by default, needs root approval, and can undo everything except a kill. |
| | `vigil-mcp` | MCP server: an AI agent can investigate incidents and request containment, but never approve it. |
| | `vigil` | Umbrella CLI: `status`, live `tail`, `doctor`, a Waybar module, and a NetGuard bridge. |

### Integrations

- **Webhooks:** ntfy (phone push), Discord, Slack or generic JSON for new incidents.
- **Syslog / CEF:** forwards to Wazuh, Splunk, Elastic or Graylog (RFC 5424 or ArcSight CEF, UDP or TCP).
- **CrowdSec active response:** bans attacker IPs from correlated incidents. It runs dry-run by default and never bans private addresses.
- **Prometheus:** `/metrics` for Grafana dashboards and alerting.
- **NetGuard / Suricata / Pi-hole / CrowdSec:** ingestion and process attribution, plus desktop notifications through the NetGuard bridge.

## Quick start

```bash
git clone https://github.com/paulmmoore3416/vigil && cd vigil
./packaging/install.sh            # builds with cargo, then installs with sudo
sudo vigil doctor                 # checks everything and prints the fix for each problem
sudo systemctl enable --now vigil-mon vigil-sentinel vigil-laps.timer
xdg-open http://127.0.0.1:47190   # Sentinel console
sudo vigil-top                    # Process Explorer
```

`vigil-guard` ships in **audit** mode. Run `vigil-guard replay /var/log/vigil/events.jsonl` to see what enforce mode would have blocked, then decide. See the [vigil-guard guide](docs/guides/vigil-guard.md).

Arch Linux: `cd packaging/arch && makepkg -si`.

## Screenshots

| Sentinel overview | Incidents |
|---|---|
| ![Overview](site/assets/sentinel-overview.png) | ![Incidents](site/assets/sentinel-incidents.png) |

## Documentation

| For | Read |
|---|---|
| Users | [Getting started](docs/guides/getting-started.md) · [vigil-top](docs/guides/vigil-top.md) · [vigil-mon](docs/guides/vigil-mon.md) · [vigil-guard](docs/guides/vigil-guard.md) · [vigil-sentinel](docs/guides/vigil-sentinel.md) · [vigil-laps](docs/guides/vigil-laps.md) · [vigil-respond and MCP](docs/guides/vigil-respond.md) · [vigil CLI](docs/guides/vigil-cli.md) · [Integrations](docs/guides/integrations.md) |
| Operators | [Operations runbook](docs/operations.md) · [Configuration](docs/reference/configuration.md) · [Security model](docs/security-model.md) |
| Detection engineers | [Rule language](docs/reference/rules.md) · [Correlation rules](docs/reference/correlation-rules.md) · [Query language](docs/reference/query-language.md) · [Event schema](docs/reference/event-schema.md) · [Rule catalog](docs/reference/rule-catalog.md) |
| Developers | [Architecture](docs/architecture.md) · [Developer guide](docs/developer/development.md) · [Adding a sensor](docs/developer/adding-a-sensor.md) · [Contributing](CONTRIBUTING.md) |

## Requirements

- Linux 5.x or later (built and tested on 7.3) with `CONFIG_PROC_EVENTS`, `CONFIG_FANOTIFY_ACCESS_PERMISSIONS` and `nf_conntrack_netlink`.
- Rust 1.85+ to build. No C toolchain and no eBPF compiler are needed: SQLite is bundled, and crypto and TLS are pure Rust.
- Root (or the capabilities listed in the systemd units) for full telemetry and enforcement. `vigil-top`, `vigil-sentinel query` and the simulators work unprivileged.

## Status

0.1.0 is a working, tested suite (74 tests). It was validated against live data from a home network security stack: about 100k historical alerts back-filled in 5.5 s, and 40-minute monitor soaks used to tune out false positives. It is not a replacement for a commercial EDR. Read the [security model](docs/security-model.md) for what it does and does not defend against.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. "Microsoft", "Sysinternals", "Sysmon", "Defender", "Sentinel" and "LAPS" are trademarks of Microsoft Corporation. Vigil is an independent project, not affiliated with or endorsed by Microsoft; the names are used only to describe the equivalent functionality.
