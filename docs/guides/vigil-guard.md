# vigil-guard: attack surface reduction

`vigil-guard` sits in the kernel's exec path (fanotify `FAN_OPEN_EXEC_PERM`). Before *any* program starts, the kernel asks vigil-guard "allow or deny?". It answers using rules about **who** is starting **what**:

| Rule | Blocks |
|---|---|
| VG-1001 | anything executed from `/tmp`, `/var/tmp`, `/dev/shm` |
| VG-1002 | browsers, mail clients and document viewers starting shells, interpreters or downloaders |
| VG-1003 | network services (web servers, PHP, databases, Redis, Jellyfin, Pi-hole …) starting shells, downloaders or recon tools |
| VG-1004 | programs run straight from `~/Downloads` |
| VG-1005 | the web-server account (uid 33, Arch `http`) starting shells, interpreters or downloaders |
| VG-1006 | hidden executables at the top of a home directory (`~/.x`, a common miner spot) |

Exceptions are allowed first: build tools running their own output in `/tmp`, AppImages, and other known-good patterns (VG-0001…0003).

## Safety model

vigil-guard is built so that it cannot lock you out:

- **Audit mode is the default.** Would-be denials are logged as `audit`, and nothing is blocked.
- **Root is never denied** (`never_deny_root = true`); those are logged as `audit` too.
- **Always-allow list:** systemd, sudo, su, pacman and vigil itself can never be blocked.
- **Fail-open:** every kernel request gets an answer, even on internal errors. If the process dies (it aborts rather than unwinding), the kernel stops asking.
- **Break-glass:** `sudo touch /run/vigil/guard.disable` allows everything within one second. Delete the file to re-arm.

## Roll-out

### Week 1: audit

```bash
sudo systemctl enable --now vigil-guard          # mode = "audit" by default
vigil tail -k exec_decision                      # watch decisions live
```

### Measure what enforce would block

Use the audit log, or vigil-mon's history:

```bash
vigil-guard replay /var/log/vigil/events.jsonl -v
# 1968 executions replayed: 0 would be BLOCKED, 0 audit-only (root actor)
vigil-sentinel query 'source:vigil-guard verdict:audit since:7d'
```

### Try individual decisions

```bash
vigil-guard simulate --actor-comm firefox /usr/bin/bash          # DENY VG-1002
vigil-guard simulate --actor-comm cargo /tmp/build/x             # ALLOW VG-0001
vigil-guard simulate /home/you/.xmr                              # DENY VG-1006
```

`simulate` exits 1 on deny, so it can be used in scripts and CI.

### Add exceptions for your workflow

```toml
# /etc/vigil/guard.d/05-local.toml   (sorts before 10-asr.toml, so it wins)
[[rule]]
id = "VG-0100"
title = "Our installer runs from /tmp"
action = "allow"
[rule.match]
"process.exe" = { glob = ["/tmp/acme-installer-*/setup"] }
"parent.comm" = { any = ["acme-update"] }
```

### Enforce

```toml
# /etc/vigil/guard.toml
mode = "enforce"
```

```bash
sudo systemctl restart vigil-guard
```

## When something is blocked

The user sees `Permission denied` when starting the program. Then:

```bash
vigil tail -k exec_decision -n 20                   # which rule
sudo touch /run/vigil/guard.disable                 # emergency: allow everything
sudo rm /run/vigil/guard.disable                    # re-arm
```

Add an `allow` rule as shown above. Five or more denials from the same parent within ten minutes create a Sentinel incident (VS-1008).

## Interpreters and scripts

For `#!` scripts the kernel performs two execs: the script, then its interpreter. vigil-guard decides on the **script** (target = the script path), then allows the interpreter exec that follows within `script_window_ms` (250 ms) on the same pid. A rule that blocks `/tmp/**` therefore blocks `/tmp/evil.sh` even though `/usr/bin/bash` itself is allowed.

Limitation: `bash /tmp/evil.sh` (an interpreter given a script *argument*) is a normal exec of bash and is not blocked by path rules. VG-1002 and VG-1003 cover this by blocking the shell itself when the parent is risky.

## Configuration reference

```toml
mode = "audit"                       # audit | enforce
filesystems = ["/", "/home", "/tmp", "/dev/shm", "/var/tmp"]   # one mark per filesystem
rules = ["/etc/vigil/guard.d"]
never_deny_root = true
always_allow = ["/usr/lib/systemd/**", "/usr/bin/sudo", …]
log_all = false                      # true = log every allow too (very verbose)
disable_file = "/run/vigil/guard.disable"
script_window_ms = 250
```
