# vigil-mon: Sysmon for Linux

`vigil-mon` records what happens on the machine (programs started, network connections made, sensitive files touched, kernel modules loaded) as structured events. Its rules tag the suspicious ones with a severity and a MITRE ATT&CK technique.

## Run it

```bash
sudo systemctl enable --now vigil-mon     # as a service (recommended)
sudo vigil-mon run --stdout               # in the foreground, also printing events
sudo vigil-mon check                      # which sensors can run, rules loaded
```

`check` tells you exactly what you will get (this example ran without root):

```
config      /etc/vigil/mon.toml (found)
rules       43 loaded from ["/etc/vigil/rules.d"]
privileges  unprivileged (degraded sensors)
process     netlink proc connector: OK
network     conntrack events: Operation not permitted (os error 1)
file        fanotify: Operation not permitted (os error 1)
file        16 watch patterns → 13 root directories
output      events → /var/log/vigil/events.jsonl
            alerts → /var/log/vigil/alerts.jsonl
```

As root, conntrack and fanotify report `OK`.

## Where events go

| File | What |
|---|---|
| `/var/log/vigil/events.jsonl` | every event ([schema](../reference/event-schema.md)), rotated at 100 MB × 5 |
| `/var/log/vigil/alerts.jsonl` | only rule hits with `action = "alert"`, in NetGuard format |
| `/run/vigil/mon.stats.json` | counters, refreshed every 10 s (`vigil status` shows them) |

```bash
vigil tail                                  # pretty live view
vigil tail -k process_exec -k net_connect   # only some kinds
vigil tail --rules-only --min medium        # only detections
jq -c 'select(.rules)' /var/log/vigil/events.jsonl | tail
```

## Sensors

| Sensor | Kernel source | Without root |
|---|---|---|
| process | netlink proc connector (exec, fork, exit, uid change) | works on most kernels |
| process fallback | `/proc` polling every 250 ms (misses very short processes) | works |
| network | `/proc/net/*` diff every second + conntrack NEW events | polling only, own processes |
| file | inotify on watched directories + fanotify `FAN_CLOSE_WRITE` (adds *which process* wrote) | inotify only |
| modules | `/proc/modules` diff | works |

## Configure

`/etc/vigil/mon.toml` holds every default; change only what you need. Common edits:

```toml
[file]
watch = ["/etc/**", "/home/*/.ssh/**", "/srv/www/**"]    # add your own sensitive paths
ignore = ["/etc/pihole/**"]                              # noisy paths

[network]
ignore_loopback = true
emit_listen = true          # report new listening sockets

[process]
emit_exit = false           # halve the event volume if you do not need exits
```

Apply changes with `sudo systemctl restart vigil-mon`. Rule-only changes need just `sudo systemctl reload vigil-mon`.

## Detections

43 shipped rules ([catalog](../reference/rule-catalog.md)), including:

- **Execution:** reverse shells (`bash -i >& /dev/tcp/…`, `nc -e`, `socat exec:`), `curl | sh`, base64-decoded payloads, programs from temp dirs, fileless (`memfd`) execution, browsers or services spawning shells, crypto-miners.
- **Persistence:** writes to `authorized_keys`, systemd units, cron, shell rc files, XDG autostart, PAM, `ld.so.preload`, new binaries in `PATH`.
- **Privilege escalation:** uid → 0 by an unusual program, changes to `sudoers`/`passwd`/`shadow`, kernel module loads.
- **Defense evasion:** history or log tampering, security services stopped, kernel-thread name masquerading.
- **Command and control:** connections to backdoor ports and Tor, temp-dir binaries using the network, shells talking to public IPs, `nc` listeners, inbound connections from the internet.

## Tune false positives

1. Find the noisy rule: `vigil-sentinel query 'rule:VM-1007 since:7d' -n 20` or `jq` over `events.jsonl`.
2. Add an exclusion in **your own file** so upgrades do not overwrite it:

   ```toml
   # /etc/vigil/rules.d/90-local.toml
   [[rule]]
   id = "VN-9001"
   title = "Ignore our backup job's ssh"
   action = "drop"
   kinds = ["net_connect"]
   [rule.match]
   "process.exe" = { any = ["/usr/local/bin/backup"] }
   "net.dst_port" = { any = [22] }
   ```

3. Replay history through the change before reloading: `vigil-mon test-rules --rules /etc/vigil/rules.d /var/log/vigil/events.jsonl`.
4. `sudo systemctl reload vigil-mon`.

To disable a shipped rule without editing it, add a `drop` rule that matches the same events, or set `enabled = false` in a copy with the same id in a later file. Duplicate ids are rejected, so remove the original first. Writing rules from scratch: [rule language](../reference/rules.md).

## Performance

Measured on a desktop with about 460 processes, 2,400 inotify-watched directories and a steady stream of execs, the release build uses about 1.5% of one core and 60 MB of RSS. Hashing is cached per (device, inode, size, mtime), so a binary is hashed once until it changes.
