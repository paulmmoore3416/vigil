# Correlation rules (vigil-sentinel)

Correlation rules live in `/etc/vigil/sentinel.d/*.toml` as `[[correlation]]` blocks. They run against normalized [records](event-schema.md#sentinel-record) and use the same condition syntax as the [rule language](rules.md). Records have flat field names (`comm`, `dst_ip`, `rule_ids` …), not dotted paths.

## Common fields

| Field | Default | Meaning |
|---|---|---|
| `id` | required | `VS-xxxx` by convention |
| `title`, `description` | | shown in incidents and the console |
| `type` | `single` | `single`, `threshold`, `sequence` |
| `severity` | `medium` | incident severity |
| `window_secs` | 300 | time window for threshold and sequence |
| `suppress_secs` | 3600 | repeats on the same entity within this time update the incident instead of opening a new one |
| `group_by` | `[]` | fields that identify the *entity* (`src_ip`, `comm` …); becomes `incident.entity` |
| `mitre` | `[]` | ATT&CK ids |
| `notify` | `true` | also write a NetGuard alert (desktop pop-up) when the incident is created |
| `enabled` | `true` | |
| `match` / `any_of` / `exclude` | | record filter, as in the rule language |

Time is **record time**, not wall-clock time, so `vigil-sentinel import` of old logs produces the same incidents live ingestion would have.

## `single`

Every matching record raises (subject to suppression):

```toml
[[correlation]]
id = "VS-1003"
title = "IDS alert traced to a local process"
type = "single"
severity = "high"
group_by = ["comm", "title"]
[correlation.match]
"source" = { any = ["suricata"] }
"comm" = { exists = true }
```

## `threshold`

Raises when `count` matching records with the same `group_by` key fall inside `window_secs`. With `distinct`, it counts unique values of that field instead of records.

```toml
[[correlation]]
id = "VS-1004"
title = "Inbound port scan"
type = "threshold"
severity = "medium"
group_by = ["src_ip"]
distinct = "dst_port"            # 15 different ports from one source in 60 s
count = 15
window_secs = 60
mitre = ["T1046"]
[correlation.match]
"kind" = { any = ["net_connect"] }
"direction" = { any = ["inbound"] }
```

## `sequence`

Ordered steps that must all occur within `window_secs`, linked by the `join` field(s). Each step has its own `match`, `any_of` and `exclude`. Partial matches are tracked per join value.

```toml
[[correlation]]
id = "VS-1001"
title = "Program from a temp directory connected to the network"
type = "sequence"
severity = "high"
window_secs = 600
join = ["pid"]
[[correlation.step]]
[correlation.step.match]
"kind" = { any = ["process_exec"] }
"exe" = { prefix = ["/tmp/", "/var/tmp/", "/dev/shm/"] }
[[correlation.step]]
[correlation.step.match]
"kind" = { any = ["net_connect", "net_listen"] }
```

Validation rejects a threshold with `count < 2` and a sequence with fewer than two steps.

## Lifecycle of an incident

`open` → `acknowledged` → `closed` (from the console or `vigil-sentinel set <id> acknowledged|closed|open --note "…"`). A closed incident is never re-opened by new hits; a new one is created instead, so history stays honest.

## Shipped rules

| ID | Type | Detects |
|---|---|---|
| VS-0001 | single | any high/critical record (tracked, no extra pop-up) |
| VS-1001 | sequence | exec from a temp dir, then that pid connects out |
| VS-1003 | single | Suricata alert attributed to a local process |
| VS-1004 | threshold | inbound port scan (≥15 distinct ports / 60 s) |
| VS-1005 | threshold | outbound fan-out (≥100 distinct IPs / 5 min) |
| VS-1006 | sequence | honeypot touch, then the same IP seen by another sensor |
| VS-1007 | sequence | Pi-hole threat lookup, then a Suricata alert |
| VS-1008 | threshold | ≥5 guard denials from one parent |
| VS-1009 | sequence | new Wi-Fi/LAN device, then it touches the honeypot |
| VS-1010 | sequence | guard denial/audit, then a persistence write |
| VS-1011 | threshold | ≥5 CrowdSec decisions in 10 min |
| VS-1012 | sequence | uid change to root, then passwd/shadow/sudoers modified |
| VS-1014 | threshold | ≥3 Wi-Fi deauth alerts in 5 min |

Full conditions: [rule catalog](rule-catalog.md) and `config/sentinel.d/10-correlation.toml`.
