# Operations runbook

## Daily

- Glance at the Waybar indicator or run `vigil status`.
- Triage open incidents in the console (Incidents tab): acknowledge what you are looking at, close with a note what was benign, and add an exclusion so it does not come back.

## Health checks

| Check | Command |
|---|---|
| Everything at once | `sudo vigil doctor` |
| Services | `systemctl status vigil-mon vigil-guard vigil-sentinel vigil-laps.timer` |
| Logs of a component | `journalctl -u vigil-mon -f` |
| Sensor drops | `jq .sensor_drops /run/vigil/mon.stats.json` (should stay 0) |
| Ingest | Console → Health, or `curl -s 127.0.0.1:47190/api/health \| jq` |
| Metrics | `curl -s 127.0.0.1:47190/metrics` |

## Common tasks

| Task | How |
|---|---|
| Reload detection rules | `sudo systemctl reload vigil-mon` (SIGHUP) |
| Reload correlation rules | `sudo systemctl reload vigil-sentinel` |
| Guard rule change | `sudo systemctl restart vigil-guard` |
| Silence a noisy detection | add a `drop` rule in `/etc/vigil/rules.d/90-local.toml` ([how](guides/vigil-mon.md#tune-false-positives)) |
| Emergency: allow all execs | `sudo touch /run/vigil/guard.disable` (remove to re-arm) |
| Rotate a password now | `sudo vigil-laps rotate breakglass` |
| Retrieve a password | `sudo vigil-laps show breakglass -i <key> --rotate-after 4h` |
| Back-fill a log | `sudo vigil-sentinel import netguard /var/log/netguard/alerts.log.1` |
| Export incidents | `curl -s '127.0.0.1:47190/api/incidents?status=all' \| jq` |

## Upgrades

```bash
cd vigil && git pull
./packaging/install.sh                # configs kept; new defaults as *.toml.new
diff /etc/vigil/mon.toml{,.new}       # merge anything new you want
sudo systemctl restart vigil-mon vigil-sentinel vigil-guard
```

Shipped rule files (`05-noise.toml`, `10-process.toml` …) are replaced on upgrade. Keep your own rules in **differently named** files, such as `90-local.toml`.

## Backup

| Path | Why |
|---|---|
| `/etc/vigil/` | configuration and local rules |
| `/var/lib/vigil/laps/` | password escrow (encrypted; useless without the offline key) |
| `/var/lib/vigil/sentinel.db` | incidents and history. Use `sqlite3 sentinel.db ".backup /backup/sentinel.db"` for a consistent copy while the service runs |
| the LAPS private key | **two** offline copies |

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `vigil-mon check` shows conntrack EPERM | not root, or `nf_conntrack_netlink` not loaded: `sudo modprobe nf_conntrack_netlink` |
| fanotify EPERM | not root, or the kernel lacks `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`; vigil-guard cannot run, vigil-mon falls back to inotify |
| file events have no process | fanotify unavailable (see above) |
| `inotify watch limit` in the log | raise `fs.inotify.max_user_watches` or narrow `file.watch` |
| A program fails with `Permission denied` | vigil-guard enforce: `vigil tail -k exec_decision -n 20` names the rule |
| Console shows grey dots | that component's heartbeat is older than 60 s: check `systemctl status` |
| IDS alerts never get a process | vigil-mon must see the connection: enable conntrack (root), and remember that only connections from *this* host can be attributed |
| Sentinel DB growing fast | lower `retention_days`, add kinds to `store_exclude_kinds`, add `drop` rules for noise in vigil-mon |
| LAPS `cannot decrypt … wrong identity?` | the key file does not match any `recipients` entry for that version |

## Incident response checklist

1. **Scope:** open the incident and its evidence, click a record, and read the *process story*.
2. **Hunt:** `ip:<addr>`, `hash:<sha256>`, `comm:<name> since:7d`, `parent:<name>`.
3. **Contain:** `sudo vigil-respond freeze <pid>`, `quarantine <file>` and `block-ip <addr>` (they need `dry_run = false`), and set vigil-guard to `enforce` if it is not already.
4. **Credentials:** `sudo vigil-laps rotate` for every account; rotate any human passwords that were in use.
5. **Persistence:** `vigil-sentinel query 'rule:VM-30* since:7d'` lists every persistence-path write.
6. **Close** with a note that explains the cause.
