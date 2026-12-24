# Security model

## What Vigil is for

Vigil gives a single Linux host (a workstation, home server or small VPS) the visibility and basic hardening that Windows admins get from Sysinternals, Defender ASR, Sentinel and LAPS. It is aimed at commodity threats and human mistakes: droppers in `/tmp`, malicious browser downloads, web-shell RCE in self-hosted apps, persistence tricks, crypto-miners, credential reuse, and noisy network attackers. It also aims to make what happened easy to reconstruct afterwards.

## What it does not defend against

- **An attacker who already has root.** Root can stop services, edit rules, truncate logs and unload anything. Vigil makes this *noisy* (security-control-disabled and log-tampering rules, module-load events, heartbeats that go stale in Sentinel, Waybar and Prometheus), but cannot prevent it. Forward to an external SIEM ([syslog integration](guides/integrations.md#2-syslog--cef-forwarding-to-another-siem)) so the evidence leaves the box.
- **Kernel rootkits.** Every sensor trusts the kernel.
- **Execution that does not call `execve`:** interpreters loading code (`python -c`, `bash script.sh`), JIT, `memfd_create` + `fexecve` (detected but not blocked), and shared-library injection. vigil-guard's parent→child rules reduce this surface; they do not remove it.
- **Data exfiltration over allowed channels**, such as HTTPS to a cloud provider.

## Trust boundaries

| Data | Who controls it | Handling |
|---|---|---|
| Process names, command lines, file paths, DNS names, IDS signatures | **attacker** | Never executed or shell-interpolated. Regexes are linear-time (Rust `regex`, no backtracking). The web UI HTML-escapes every value. SQL is parameterized. |
| Rule files, configuration | root | Validated at load; invalid rules are rejected with the file and rule id. |
| Escrowed passwords | — | Encrypted to offline keys; the host cannot decrypt them. |
| Response requests | members of `vigil`, including AI agents misled by hostile log text | Validated by vigil-respond whoever asks. Only root approves. Targets are pinned by pid and start time, content hash or parsed address. |
| Sentinel API | local users | Loopback only. State changes need `X-Vigil: 1` (blocks cross-site requests from browsers). Any local user who can reach 127.0.0.1:47190 can *read* the console, so on multi-user hosts put it behind an authenticating proxy or restrict it with firewall owner matching. |

## Component hardening

| Component | Privilege | systemd sandbox |
|---|---|---|
| vigil-mon | root, bounded to NET_ADMIN, SYS_ADMIN, SYS_PTRACE, DAC_READ_SEARCH, DAC_OVERRIDE | `ProtectSystem=strict`, `ProtectHome=read-only`, W^X, address families limited to netlink, unix and inet |
| vigil-guard | root, bounded to SYS_ADMIN, SYS_PTRACE, DAC_READ_SEARCH | as above plus `PrivateNetwork=yes`, `OOMScoreAdjust=-900` |
| vigil-sentinel | root with only `CAP_DAC_READ_SEARCH` | strict FS, `SystemCallFilter=@system-service`, no new privileges, private devices, kernel tunables and logs protected |
| vigil-laps | root, oneshot | `ProtectHome=read-only`, private tmp |
| vigil-respond | root, bounded to KILL, NET_ADMIN, SYS_PTRACE, DAC_READ_SEARCH, DAC_OVERRIDE, CHOWN, FOWNER | strict FS; can write only its state and the quarantine roots; no IP sockets |
| vigil-mcp | your user | none needed: no privilege |
| bridge | root, no capabilities | private network; writes only to `/var/log/netguard` |

Memory safety: the code is safe Rust except for about 50 small `unsafe` blocks at the libc boundary (netlink and fanotify sockets, inotify, `getifaddrs`, `kill`, `getuid`, signal handlers), each wrapping a single system call.

## Failure modes

| Failure | Effect | Mitigation |
|---|---|---|
| vigil-guard crashes or hangs | the kernel would hold execs | every event answered, `panic=abort` so the fd closes and the kernel stops asking, `Restart=always`, break-glass file |
| vigil-mon channel overflow | events dropped | bounded queue, drop counter, `sensor_status` event and the `mon.stats.json` counter |
| log rotation while Sentinel is down | none | cursors are inode + offset; the old file is drained before switching |
| LAPS rotation fails mid-way | old password still valid | escrow before apply, `applied=false` recorded, alert raised |
| webhook endpoint down | notifications missed | counted in `/metrics`; incidents remain in Sentinel |

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md).
