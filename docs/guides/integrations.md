# Integrations

Vigil ships five integrations. Four of them are configured in `/etc/vigil/sentinel.toml` under `[integrations]`; the NetGuard bridge is a systemd service. All are off by default. Check the configuration with `sudo vigil-sentinel check`, then apply it with `sudo systemctl restart vigil-sentinel`.

Deliveries run on a separate thread with a bounded queue, so a slow or unreachable endpoint never delays ingestion or correlation. Outcomes are counted in `/metrics` (`vigil_integration_events_total`).

## 1. Push notifications: ntfy, Discord, Slack, generic JSON

One message per **new incident** at or above `min_severity`.

```toml
[[integrations.webhook]]
name = "phone"
url = "https://ntfy.sh/pick-a-long-random-topic-name"
format = "ntfy"
min_severity = "high"

[[integrations.webhook]]
name = "team"
url = "https://discord.com/api/webhooks/123/abc"
format = "discord"            # coloured embed with host, entity, MITRE
min_severity = "medium"
rules = ["VS-1001", "VS-1003", "VS-1012"]   # optional filter

[[integrations.webhook]]
name = "soar"
url = "https://automation.example/hooks/vigil"
format = "json"
headers = { Authorization = "Bearer s3cr3t" }
```

| format | Body |
|---|---|
| `ntfy` | plain text; `Title`, `Priority` (critical = 5 … low = 2) and `Tags: shield` headers. Works with ntfy.sh or a self-hosted ntfy, including its Android/iOS apps |
| `discord` | embed coloured by severity |
| `slack` | `{"text": …}`, which also works for Mattermost, Rocket.Chat and Google Chat incoming webhooks |
| `json` | `{source, host, incident, rule, title, severity, entity, summary, mitre}` |

**Privacy.** Incident text can include process names, command lines and IP addresses. Use a self-hosted ntfy or a private channel for anything sensitive, and treat the ntfy topic name like a password.

## 2. Syslog / CEF forwarding to another SIEM

Sends every new incident, plus individual records at or above `records_min_severity`, to Wazuh, Splunk, Elastic, Graylog, QRadar, or anything else that accepts syslog.

```toml
[integrations.syslog]
target = "udp://192.0.2.10:514"       # tcp://host:port uses RFC 6587 octet-counted framing
format = "rfc5424"                    # or "cef"
records_min_severity = "high"
```

RFC 5424 (facility local4, structured data under `vigil@32473`):

```
<163>1 2026-12-18T20:01:02.118-06:00 ws1 vigil-sentinel - VS-1004 [vigil@32473 severity="medium" incident="7" entity="src_ip=203.0.113.9" mitre="T1046" msg="17 distinct dst_port in 60s"] Inbound port scan
```

CEF:

```
<163>Dec 18 20:01:02 ws1 CEF:0|Vigil|Sentinel|0.1.0|VS-1004|Inbound port scan|5|dvchost=ws1 cn1=7 cs1=src_ip\=203.0.113.9 cs2=T1046 msg=17 distinct dst_port in 60s
```

Record fields map to `src`, `dst`, `spid`, `sproc` and `filePath`. `cs1` is the incident entity and `cs2` the MITRE ids.

## 3. CrowdSec active response

Turns correlated detections into firewall bans through your existing CrowdSec bouncers.

```toml
[integrations.crowdsec]
enabled = true
dry_run = true                 # start here: logs "would ban …" and counts it in /metrics
min_severity = "medium"
rules = ["VS-1004", "VS-1006", "VS-1011"]   # port scan, honeypot prober, ban burst
duration = "4h"
command = ["cscli", "decisions", "add"]
# CrowdSec in Docker:
# command = ["docker", "exec", "crowdsec", "cscli", "decisions", "add"]
allowlist = ["203.0.113.0/24"]  # your office, VPN egress, monitoring …
```

The IP to ban comes from the incident entity (`src_ip=…`), or else from public addresses in its evidence. Safety rails that cannot be turned off:

- private, loopback, link-local, CGNAT/Tailscale (`100.64.0.0/10`), multicast and unspecified addresses are **never** banned
- only listed rules can trigger a ban
- the command gets the IP as a separate argument (`--ip 203.0.113.9`); no shell is involved

Watch `journalctl -u vigil-sentinel | grep crowdsec` for a few days in dry-run mode, then set `dry_run = false`. Lift a ban with `cscli decisions delete --ip …`.

## 4. Prometheus metrics

Always on, at `http://127.0.0.1:47190/metrics`:

| Metric | Labels |
|---|---|
| `vigil_sentinel_ingested_total` | `source` |
| `vigil_sentinel_parse_errors_total`, `vigil_sentinel_enriched_total`, `vigil_sentinel_incidents_created_total` | |
| `vigil_sentinel_records_24h` | `severity` |
| `vigil_sentinel_open_incidents` | `severity` |
| `vigil_guard_verdicts_24h` | `verdict` |
| `vigil_heartbeat_age_seconds` | `component` |
| `vigil_integration_events_total` | `integration`, `outcome` |

```yaml
# prometheus.yml
scrape_configs:
  - job_name: vigil
    static_configs: [{ targets: ["127.0.0.1:47190"] }]
```

Example alerting rules:

```yaml
groups:
- name: vigil
  rules:
  - alert: VigilComponentDown
    expr: vigil_heartbeat_age_seconds > 120
    for: 2m
  - alert: VigilHighIncident
    expr: sum(vigil_sentinel_open_incidents{severity=~"high|critical"}) > 0
  - alert: VigilWebhookFailing
    expr: increase(vigil_integration_events_total{integration="webhook",outcome="failed"}[15m]) > 0
```

## 5. NetGuard bridge: desktop notifications

On hosts running the NetGuard stack (Suricata, CrowdSec, Pi-hole threat watch and alertd), the bridge copies Vigil alerts of medium severity and above into NetGuard's alert log, so `netguard-alertd` shows them as desktop pop-ups next to IDS alerts:

```bash
sudo systemctl enable --now vigil-netguard-bridge
```

Sentinel reads NetGuard's log too, but skips `vigil-*` sources there, so nothing is counted twice and nothing loops.

## Also built in

- **Waybar** status indicator: `packaging/waybar/README.md`
- **Shell completions and man pages** for every tool, installed by `install.sh`
- **JSON API** for your own tooling: `GET /api/summary`, `/api/search?q=…`, `/api/incidents`, `/api/incidents/{id}`, `/api/record/{id}`, `/api/story?pid=…&ts=…`, `/api/rules`, `/api/health`. Status changes need `POST /api/incidents/{id}` with header `X-Vigil: 1` and a JSON body `{"status":"closed","note":"…"}`.
