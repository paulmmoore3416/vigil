# Architecture

Vigil is a Cargo workspace of one library and eight binaries. The components share files with a single schema: producers append JSON Lines and consumers tail them. Each piece can therefore be started, stopped, upgraded or replaced independently. A consumer that is down simply catches up from its saved cursor. The one exception is `vigil-respond`, which takes requests on a Unix socket.

```
                    ┌──────────────── kernel ────────────────┐
                    │ proc connector  conntrack  inotify     │
                    │ fanotify        /proc      /sys/module │
                    └───┬──────────────┬──────────────┬──────┘
                        │              │              │ FAN_OPEN_EXEC_PERM
                 ┌──────▼──────┐       │        ┌─────▼───────┐
  vigil-top ◄────┤ vigil-core  │       │        │ vigil-guard │──► guard.jsonl
  (live /proc)   │ procfs, net,│  ┌────▼─────┐  │ allow/deny  │
                 │ rules, event│◄─┤ vigil-mon│  └─────────────┘
                 └─────────────┘  │ sensors →│──► events.jsonl
                                  │ pipeline │──► alerts.jsonl ──► vigil bridge ──► NetGuard alertd
                                  └──────────┘          ▲                          (desktop pop-ups)
                                                        │
   NetGuard alerts.log ─┐                               │
   Suricata eve.json ───┼──► vigil-sentinel ────────────┘  (new incidents)
   events / guard.jsonl ┘    tail → normalize → SQLite → enrich → correlate
                              │                                │
                              ├─ web console + JSON API :47190 ├─ webhooks (ntfy/Discord/Slack)
                              └─ /metrics (Prometheus)         ├─ syslog / CEF → external SIEM
                                                               └─ CrowdSec active response
   vigil-laps (timer) ── chpasswd / command ── age-encrypted escrow ── laps.jsonl + alerts
```

## Crates

| Crate | Kind | Responsibility |
|---|---|---|
| `vigil-core` | lib | Event schema, `/proc` parsing, socket tables, CIDR, rule engine, JSONL writer with rotation, `tail -F` reader, NetGuard alert sink, user and hash caches, signals, paths, man and completion generation |
| `vigil-top` | bin | ratatui TUI: `Collector` (CPU deltas, tree), suspicion heuristics, detail tabs |
| `vigil-mon` | bin | Sensor threads → bounded channel → `Pipeline` (enrich, rules, sinks) |
| `vigil-guard` | bin | fanotify permission loop → `Engine::decide` → always responds |
| `vigil-sentinel` | bin | `Ingestor` (tails, normalize, store, enrich, correlate), axum web, integrations thread |
| `vigil-laps` | bin | Generator, age vault, rotation state machine |
| `vigil-respond` | bin | Socket service: `Engine` (policy, approval, playbooks) → `actuate` (pidfd signals, quarantine, nftables) |
| `vigil-mcp` | bin | Unprivileged MCP server over stdio: reads Sentinel's API, files requests with vigil-respond |
| `vigil` | bin | status, tail, doctor, waybar, bridge |

## Design decisions

**Files as the bus.** JSONL on local disk is greppable, survives restarts, works with `jq`, and is what NetGuard, Suricata and most log shippers already speak. Every reader uses `vigil_core::output::Tail`, which follows by inode and offset: it handles rotation (rename + create), truncation and partial lines. Sentinel persists `(inode, offset)` cursors in SQLite in the same transaction as the records, so a crash neither loses nor duplicates data.

**No eBPF (yet).** The netlink proc connector, conntrack events, inotify and fanotify are all stable kernel ABIs that need no compiler on the target, no BTF and no kernel-version matrix. The cost is less context: no syscall arguments, and file events without a pid unless fanotify is available. The sensor interface (`sensors::Raw` into a channel) was designed so an eBPF backend can be added as another producer. See [adding a sensor](developer/adding-a-sensor.md).

**Capture at exec time.** Short-lived processes exit before a poller can see them. `proc_netlink` reads `/proc/<pid>` *inside* the EXEC callback, and the pipeline keeps a pid cache (primed from `/proc` at start) so exit and network events are still attributed after the process is gone.

**One rule engine, three consumers.** `vigil_core::rules::Matcher` evaluates conditions over dotted JSON paths with array fan-out. vigil-mon applies it to events, vigil-guard to exec requests, and vigil-sentinel to normalized records (inside its correlation engine). One syntax covers detection, prevention and correlation.

**Fail-open, fail-loud prevention.** vigil-guard answers *every* permission event, including on internal error, and is built with `panic = "abort"` so the kernel releases blocked execs if it dies. It never denies root by default, has a break-glass file checked every second, and starts in audit mode. A security tool that can brick the host will be uninstalled; this one is designed to be left on.

**Write-only escrow.** vigil-laps encrypts to age *recipients* (public keys). A compromised host can rotate passwords but cannot decrypt past or current ones. The order is escrow, `fsync`, then apply, so a crash at any point leaves either the old password (still valid) or a stored new one.

**Loopback web, CSRF by header.** The console binds 127.0.0.1. State-changing API calls require `X-Vigil: 1`, which a cross-origin page cannot send without a CORS pre-flight that the server never approves. All log-derived text is HTML-escaped in the UI, because attackers control log content.

## Data flow details

### vigil-mon

```
proc_netlink ─┐ (or proc_poll fallback)
network ──────┤   try_send ──► std::sync::mpsc::sync_channel (65 536)
file ─────────┤                 │ drop counter on overflow → sensor_status
modules ──────┘                 ▼
                          Pipeline::handle(Raw)
                     ├─ process cache / fork map / exe sha256 (dev,ino,size,mtime cache)
                     ├─ build Event (schema v1)
                     ├─ RuleSet::apply  → tag, raise severity, drop, alert
                     └─ Sink: events.jsonl (rotated) + alerts.jsonl (deduped)
```

Network sensing diffs `/proc/net/{tcp,udp}{,6}` by socket inode and maps inodes to pids through `/proc/*/fd`. A connection gets one key regardless of which end is local, so loopback pairs are reported once. Conntrack `NEW` events add short-lived connections that the poller misses, plus inbound and forwarded flows.

### vigil-sentinel

Every source line is normalized into `Record` (a flat schema with `raw` preserved), inserted, then:

1. **Enrichment.** A `net_connect` record from vigil-mon is cached under its 5-tuple for 30 minutes. A Suricata/NetGuard alert with the same tuple is annotated with the process (`comm`, `pid`, `exe`). Alerts that arrive *before* the connection event wait up to 120 s in a pending queue.
2. **Correlation.** Each enabled rule sees the record. `single` raises immediately; `threshold` keeps per-group sliding windows with optional distinct-value counting; `sequence` keeps per-join-key partial matches that must complete their steps in order within the window. Rule time is record time, so back-fills correlate exactly as live data would.
3. **Incidents.** A hit is upserted on (rule, entity) while open and inside `suppress_secs`. Repeats increment `count` and append evidence (capped at 200).
4. **Fan-out.** On a new incident the integrations thread receives a copy (bounded queue; drops are counted in `/metrics`), and so does `alerts.jsonl` if the rule has `notify`.

## Paths

| Path | Contents | Override |
|---|---|---|
| `/etc/vigil/{mon,guard,sentinel,laps}.toml` | configuration | `VIGIL_ETC`, `-c` |
| `/etc/vigil/{rules.d,guard.d,sentinel.d}/*.toml` | rule packs | `--rules` |
| `/var/log/vigil/events.jsonl` | vigil-mon events | `VIGIL_LOG` |
| `/var/log/vigil/guard.jsonl` | vigil-guard decisions | |
| `/var/log/vigil/alerts.jsonl` | NetGuard-format alerts from all components | |
| `/var/log/vigil/laps.jsonl` | LAPS audit trail | |
| `/var/lib/vigil/sentinel.db` | SQLite (WAL) | `VIGIL_STATE`, `--db` |
| `/var/lib/vigil/laps/` | age-encrypted escrow + index | |
| `/run/vigil/*.heartbeat`, `mon.stats.json`, `guard.disable` | liveness, counters, break-glass | `VIGIL_RUN` |
