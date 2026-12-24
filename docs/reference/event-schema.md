# Event schema (v1)

All Vigil producers write one JSON object per line. Fields that do not apply are **omitted**, never `null`. Consumers must ignore unknown fields: new fields may be added within v1, and only a breaking change bumps `v`.

## Envelope

| Field | Type | Notes |
|---|---|---|
| `v` | int | Schema version, currently `1` |
| `ts` | string | RFC 3339 with nanoseconds and local offset |
| `host` | string | Hostname |
| `sensor` | string | `vigil-mon`, `vigil-guard`, `vigil-laps`, `vigil-respond` |
| `kind` | string | See below |
| `severity` | string | `info` < `low` < `medium` < `high` < `critical` |
| `process` | object | The acting process |
| `parent` | object | Its parent, when known |
| `net` | object | Network tuple |
| `file` | object | File details |
| `decision` | object | vigil-guard verdict |
| `rules` | array | Rules that matched: `{id, title, severity, mitre?}` |
| `message` | string | Free text (sensor status, LAPS audit) |

## Kinds

| kind | Producer | Objects present |
|---|---|---|
| `process_exec` | mon | process, parent |
| `process_exit` | mon | process, `message` (`exit code N`); only for processes that exec'd an image |
| `process_cred_change` | mon | process, `message` (`uid 1000 -> ruid 0 euid 0`) |
| `net_connect` | mon | process?, net |
| `net_listen` | mon | process?, net |
| `file_create` / `file_modify` / `file_delete` / `file_rename` | mon | file, process (modify only, with fanotify) |
| `module_change` | mon | `message` (`loaded X` / `unloaded X`) |
| `exec_decision` | guard | process (target), parent (actor), decision |
| `sensor_status` | mon, guard, laps | message |
| `response_action` | respond | decision (the outcome: `pending`, `done`, `dry_run`, `refused` …), message, and process, file or net for the target |

## `process`

| Field | Type | Example |
|---|---|---|
| `pid`, `ppid` | int | `4117570` |
| `uid` | int | `1000` |
| `user` | string | `alice` |
| `comm` | string | `rustc` (kernel task name, max 15 chars) |
| `exe` | string | `/usr/bin/rustc`; ends in ` (deleted)` for unlinked images |
| `cmdline` | string | argv joined with spaces |
| `cwd` | string | |
| `sha256` | string | hex SHA-256 of `exe` (binaries ≤ 256 MiB; cached by dev/inode/size/mtime) |
| `start_ticks` | int | `/proc/<pid>/stat` starttime; with pid, unique per boot |
| `cgroup` | string | `docker:<id12>`, `podman:<id12>`, `system:<unit>`, `user:<slice>` |
| `tty` | string | `pts/3` |

## `net`

| Field | Type | Notes |
|---|---|---|
| `proto` | string | `tcp`, `tcp6`, `udp`, `udp6` |
| `src_ip`, `src_port` | string, int | local side for outbound, remote side for inbound |
| `dst_ip`, `dst_port` | string, int | |
| `direction` | string | `outbound`, `inbound`, `forwarded` (conntrack), `listen` |
| `inode` | int | socket inode (links to `/proc/<pid>/fd`) |

IPv4-mapped IPv6 addresses are unmapped (`::ffff:1.2.3.4` becomes `1.2.3.4`).

## `file`

| Field | Notes |
|---|---|
| `path` | absolute path |
| `target` | new path for `file_rename` |
| `sha256` | reserved: not populated by vigil-mon 0.1 |

## `decision`

| Field | Notes |
|---|---|
| `verdict` | `allow`, `deny`, `audit` (would deny; allowed because of audit mode or root safety) |
| `latency_us` | time from kernel event to response |

## Example

```json
{"v":1,"ts":"2026-12-18T19:41:02.118-06:00","host":"ws1","sensor":"vigil-mon","kind":"net_connect","severity":"high",
 "process":{"pid":5120,"ppid":5101,"uid":1000,"user":"alice","comm":"python3","exe":"/usr/bin/python3.14",
            "cmdline":"python3 -c import socket…","sha256":"9f…"},
 "net":{"proto":"tcp","src_ip":"192.168.1.20","src_port":50590,"dst_ip":"192.0.2.1","dst_port":4444,"direction":"outbound","inode":5017458},
 "rules":[{"id":"VM-2001","title":"Connection to a backdoor / C2 port","severity":"high","mitre":["T1571"]}]}
```

## NetGuard alert format (`alerts.jsonl`)

Alerts are deliberately in the format NetGuard's `alertd` already consumes:

```json
{"ts":"2026-12-18T19:41:02-0600","sev":"high","source":"vigil-mon","title":"Connection to a backdoor / C2 port","detail":"python3[5120] → 192.0.2.1:4444 [VM-2001]"}
```

`sev` is NetGuard's three-level scale: `info` and `low` map to `low`, `medium` stays `medium`, and `high` and `critical` map to `high`. Identical `(title, detail)` pairs are de-duplicated within each producer's `alert_dedup_secs`.

## Sentinel `Record`

Sentinel flattens every source into one row type, which is what the [query language](query-language.md) and [correlation rules](correlation-rules.md) address:

`id ts source kind severity title summary host pid ppid comm exe cmdline user parent_comm proto src_ip src_port dst_ip dst_port direction path domain sha256 verdict rule_ids mitre raw`

`ts` is epoch milliseconds. `raw` keeps the original line. `source` is the producer (`vigil-mon`, `vigil-guard`, `suricata`, `crowdsec`, `honeypot`, `pihole`, `wifi`, `watchdog` …). Suricata alerts get `kind = "alert"`.
