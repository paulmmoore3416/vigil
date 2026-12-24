# Configuration reference

Every file is optional: a missing file means "all defaults", and every key inside a file is optional too. Unknown keys are **rejected**, so a typo fails loudly at start instead of being silently ignored. Print the effective configuration with `<tool> print-config`.

| File | Tool | Env override for the path |
|---|---|---|
| `/etc/vigil/mon.toml` | vigil-mon | `VIGIL_MON_CONFIG` |
| `/etc/vigil/guard.toml` | vigil-guard | `VIGIL_GUARD_CONFIG` |
| `/etc/vigil/sentinel.toml` | vigil-sentinel | `VIGIL_SENTINEL_CONFIG` |
| `/etc/vigil/laps.toml` | vigil-laps | `VIGIL_LAPS_CONFIG` |

Directory overrides (handy for testing as a normal user): `VIGIL_ETC`, `VIGIL_LOG`, `VIGIL_STATE`, `VIGIL_RUN`.

```bash
mkdir -p /tmp/v && VIGIL_LOG=/tmp/v/log VIGIL_RUN=/tmp/v/run VIGIL_STATE=/tmp/v/state \
  vigil-mon run --rules ./config/rules.d --stdout
```

## mon.toml

| Key | Default | |
|---|---|---|
| `rules` | `["/etc/vigil/rules.d"]` | files or directories |
| `stdout` | `false` | also print events |
| `output.events` / `output.alerts` | `/var/log/vigil/{events,alerts}.jsonl` | |
| `output.max_mb` / `output.keep` | `100` / `5` | rotation |
| `output.alert_dedup_secs` | `600` | identical alerts suppressed for this long |
| `output.min_alert_severity` | `low` | alerts below this are not written |
| `process.enabled` | `true` | |
| `process.backend` | `auto` | `auto` (netlink, falling back to poll), `netlink`, `poll` |
| `process.poll_ms` | `250` | poll backend interval |
| `process.emit_exit` | `true` | |
| `process.hash` | `true` | SHA-256 of executables |
| `network.enabled` / `network.poll_ms` | `true` / `1000` | |
| `network.conntrack` / `conntrack_protocols` | `true` / `["tcp"]` | |
| `network.ignore_loopback` | `true` | |
| `network.emit_listen` | `true` | UDP sockets on ephemeral ports are not reported as listeners |
| `file.enabled` / `file.fanotify` | `true` / `true` | |
| `file.max_watches` | `8192` | cap on inotify watches |
| `file.watch` / `file.ignore` | see `config/mon.toml` | globs, `**` recursive |
| `modules.enabled` / `modules.poll_secs` | `true` / `5` | |

## guard.toml

| Key | Default | |
|---|---|---|
| `mode` | `audit` | `audit` or `enforce` |
| `filesystems` | `/`, `/home`, `/tmp`, `/dev/shm`, `/var/tmp` | mount points to mark (deduplicated by filesystem id) |
| `rules` | `["/etc/vigil/guard.d"]` | |
| `never_deny_root` | `true` | |
| `always_allow` | systemd, sudo, su, pacman, vigil-* | globs on the target |
| `log_all` | `false` | also log allows |
| `disable_file` | `/run/vigil/guard.disable` | break-glass |
| `script_window_ms` | `250` | interpreter continuation window |
| `output.*` | `/var/log/vigil/guard.jsonl`, 50 MB × 5, dedup 300 s | |

## sentinel.toml

| Key | Default | |
|---|---|---|
| `db` | `/var/lib/vigil/sentinel.db` | |
| `listen` | `127.0.0.1:47190` | keep on loopback |
| `retention_days` | `30` | |
| `rules` | `["/etc/vigil/sentinel.d"]` | |
| `poll_ms` | `1000` | |
| `store_exclude_kinds` | `["process_exit"]` | |
| `alert_min_severity` | `medium` | for `notify` rules writing to alerts.jsonl |
| `alerts` | `/var/log/vigil/alerts.jsonl` | |
| `[[source]]` | vigil-mon, vigil-guard, vigil-respond, netguard, suricata-eve (disabled) | `name`, `format` (`vigil`/`netguard`/`eve`), `path`, `from_start`, `enabled` |
| `[integrations]` | all off | see [integrations](../guides/integrations.md) |

## respond.toml

| Key | Default | |
|---|---|---|
| `dry_run` | `true` | check and record, change nothing |
| `request_group` | `vigil` | may file requests; root approves |
| `pending_ttl_secs` / `max_pending` | `3600` / `50` | |
| `max_auto_per_hour` | `20` | further automatic actions wait for approval |
| `block_ttl_secs` / `max_block_ttl_secs` | `14400` / `604800` | |
| `allow_ips` | `[]` | addresses or CIDRs never blocked |
| `protected_exes` / `protected_paths` | system processes / SSH and GPG keys, shell profiles | globs; setting them replaces the defaults |
| `quarantine_roots` | `/tmp`, `/var/tmp`, `/dev/shm`, `/home` | also adjust `ReadWritePaths` in the unit |
| `max_file_mb` | `256` | |
| `sentinel_db`, `state`, `quarantine`, `events`, `nft` | standard paths | |
| `[[playbook]]` | three, disabled | `id`, `rules`, `action` (`freeze_process`/`quarantine_file`/`block_ip`), `min_severity`, `enabled`, `auto` |

## laps.toml

| Key | Default | |
|---|---|---|
| `recipients` | `[]` | age public keys (`age1…`); required to rotate |
| `store` | `/var/lib/vigil/laps` | |
| `max_age_days` | `30` | |
| `style` / `length` | `random` / `24` | `pronounceable`: length = number of 4-letter groups (5–12) |
| `events` / `alerts` | `/var/log/vigil/laps.jsonl` / alerts.jsonl | |
| `[[account]]` | | `name`, `target` (`local`/`command`), `command`, `stdin_format`, `max_age_days`, `style`, `length`, `enabled`, `allow_human` |
