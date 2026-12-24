# vigil-sentinel: SIEM and incident console

Sentinel collects everything (Vigil's own events, NetGuard alerts, Suricata IDS, CrowdSec, honeypot, Pi-hole, Wi-Fi IDS) into one searchable database. It correlates related events into **incidents** and shows them in a web console.

## Start

```bash
sudo systemctl enable --now vigil-sentinel
vigil open                         # or browse to http://127.0.0.1:47190
```

The first run reads existing logs from the beginning (`from_start = true`). About 100k NetGuard alerts take about 5 seconds.

## The console

| Tab | Use it to |
|---|---|
| **Overview** | KPIs (open incidents, records in the last 24 h, high+, guard blocks), a 24-hour activity chart by severity, records by source, the processes using the network most, top remote addresses, open incidents, and recent medium+ records |
| **Incidents** | Triage: filter by status, open an incident to see its evidence records, then **Acknowledge**, **Close** or **Reopen** it with a note |
| **Response** | Containment, live: requests waiting for approval, actions in force, recent actions and playbooks. See [vigil-respond](vigil-respond.md) |
| **Hunt** | Search with the [query language](../reference/query-language.md). Click a record to see its raw JSON and its *process story*: everything that pid and its children did around that time |
| **Rules** | Every correlation rule with its type, window and description |
| **Health** | Heartbeats of each component, ingest counters per source, enrichment count, parse errors |

The dots at the top right show component health at a glance: green for a heartbeat under 60 s, grey for not running.

### Themes

Pick a theme from the menu at the top right: Light, Dark (default), Gray, Cyberpunk, Lo-fi, Mountain or Coffee House. The choice is stored in that browser and applies to every open console tab. Themes are built into the page, so nothing is downloaded.

## Incidents

An incident is created when a [correlation rule](../reference/correlation-rules.md) fires. It has:

- an **entity**: what it is about (`src_ip=203.0.113.9`, `comm=python3`)
- a **count** and **evidence**: further hits on the same entity update the same incident instead of creating new ones, for `suppress_secs`
- a **status**: open, acknowledged, closed

From the terminal:

```bash
vigil-sentinel incidents                       # open ones
vigil-sentinel incidents --status all
vigil-sentinel show 42                         # details + evidence
vigil-sentinel set 42 acknowledged --note "checking with Bob"
vigil-sentinel set 42 closed --note "backup job, excluded in 90-local"
```

## IDS alerts with a process name

Suricata sees packets but not programs. vigil-mon sees programs but not payloads. Sentinel joins the two on the connection 5-tuple, so an alert such as

`ET MALWARE Possible C2 beacon — 192.168.1.20:50590 → 198.51.100.7:443`

becomes

`ET MALWARE Possible C2 beacon … [process: updater pid 5120]`

and rule VS-1003 opens an incident naming the program. The alert can arrive up to two minutes before the connection event and still be matched.

To enable Suricata EVE ingestion directly (NetGuard already forwards Suricata alerts), set the path and enable the source:

```toml
[[source]]
name = "suricata-eve"
format = "eve"
path = "/var/log/suricata/eve.json"
enabled = true
```

## Back-fill old logs

```bash
sudo vigil-sentinel import netguard /var/log/netguard/alerts.log.1
sudo vigil-sentinel import vigil /var/log/vigil/events.jsonl.1
sudo vigil-sentinel import eve /var/log/suricata/eve.json.1
```

Correlation runs on imported data with the records' own timestamps.

## Retention and size

`retention_days = 30` (pruned every 6 hours). `store_exclude_kinds = ["process_exit"]` keeps the database lean. Storage is roughly 0.9 KB per record (185,000 records took 170 MB in testing), so a desktop plus a home IDS producing 20,000 records a day needs about 550 MB for 30 days.

## Integrations

Push to your phone, forward to another SIEM, auto-ban with CrowdSec, and scrape metrics with Prometheus: see [integrations](integrations.md).

## Security notes

- The console listens on **127.0.0.1 only**. To reach it from another machine, use SSH (`ssh -L 47190:127.0.0.1:47190 host`) or a reverse proxy *with authentication*. Never bind it to `0.0.0.0` on an untrusted network.
- Changes through the API require the `X-Vigil: 1` header (CSRF protection), and every value from logs is HTML-escaped.
