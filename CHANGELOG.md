# Changelog

## Unreleased

- **vigil-sentinel:** seven console themes (Light, Dark, Gray, Cyberpunk, Lo-fi, Mountain, Coffee House), remembered per browser.
- **vigil-sentinel:** live updates pushed to the console (`/api/stream`), a Response tab, and response metrics.
- **vigil-respond:** new service for containment: freeze or kill a process, quarantine a file, block an address. Dry-run by default, root approval, undo, expiring blocks, playbooks (off by default), audit log.
- **vigil-mcp:** new MCP server: AI agents can investigate incidents and request, but never approve, containment.

## 0.1.0 (2026-12-18)

First release.

- **vigil-top:** Process Explorer–style TUI: process tree, CPU/memory, detail tabs (files, sockets, modules, masked environment, ancestry), network view, suspicious-process heuristics, signals, SHA-256, JSON snapshot mode.
- **vigil-mon:** Sysmon-style telemetry: netlink proc connector (with `/proc` polling fallback), socket-table and conntrack network sensing with process attribution, inotify + fanotify file monitoring, kernel-module changes; TOML rule engine; 43 rules with MITRE ATT&CK mapping; NetGuard-format alerts; SIGHUP reload.
- **vigil-guard:** fanotify exec-permission enforcement with audit/enforce modes, script/interpreter handling, root safety, always-allow list, break-glass file, `simulate` and `replay`; 10 ASR rules.
- **vigil-sentinel:** SQLite SIEM: Vigil/NetGuard/Suricata ingestion with persisted cursors, a query language, single/threshold/sequence correlation (13 rules), incident lifecycle, IDS-alert → process attribution, web console, JSON API, Prometheus metrics.
- **vigil-laps:** password rotation for local and command-based accounts, age-encrypted escrow written before apply, audited retrieval, post-use rotation, safety refusals, systemd timer.
- **vigil:** status, live tail, doctor, Waybar module, NetGuard bridge, completions.
- **Integrations:** ntfy/Discord/Slack/JSON webhooks; syslog RFC 5424 / CEF over UDP/TCP; CrowdSec active response; Prometheus.
- **Packaging:** installer/uninstaller, hardened systemd units, Arch PKGBUILD, man pages, bash/zsh/fish completions, desktop entries.
