# Rule language (vigil-mon and vigil-guard)

Rules are TOML files in a directory (`/etc/vigil/rules.d`, `/etc/vigil/guard.d`), loaded in file-name order. Use number prefixes (`10-process.toml`, `90-local.toml`) to control ordering. Rule ids must be unique across all files. Reload without a restart with `sudo systemctl reload vigil-mon` (SIGHUP).

```toml
[[rule]]
id = "VM-1002"                       # unique; VM = mon, VG = guard, VN = noise, VS = sentinel
title = "Execution from a temporary directory"
description = "Programs rarely live in /tmp; droppers do."
severity = "high"                    # info | low | medium | high | critical
kinds = ["process_exec"]             # optional; empty = every kind
mitre = ["T1204.002"]                # optional ATT&CK technique ids
action = "alert"                     # see Actions
enabled = true                       # default true

[rule.match]                         # ALL of these must hold (AND)
"process.exe" = { glob = ["/tmp/**", "/dev/shm/**", "/var/tmp/**"] }

[[rule.any_of]]                      # optional: at least ONE block must hold
"parent.comm" = { any = ["bash", "sh"] }
[[rule.any_of]]
"process.uid" = { lt = 1000 }

[[rule.exclude]]                     # optional: ANY block that holds vetoes the match
"process.exe" = { glob = ["/tmp/cargo-install*/**"] }
```

Inside one block, every key must match (AND). `any_of` blocks are OR-ed together, and `exclude` blocks are OR-ed vetoes.

## Field paths

Paths are dotted into the [event JSON](event-schema.md): `process.exe`, `parent.comm`, `net.dst_port`, `file.path`, `decision.verdict`, `kind`, `severity`, `message`. Arrays fan out, so `rules.id` matches if *any* element matches. A path that is absent never matches, except under `exists = false` or `not`.

For **vigil-guard**, rules see a synthetic event: `process.exe` and `process.comm` are the *target* being executed, `parent.*` is the *actor* calling `execve`, `process.uid` is the actor's uid, and `kind` is `exec_decision`.

## Conditions

| Condition | Matches when | Example |
|---|---|---|
| `any` | equal to any value (strings exact, numbers numeric) | `{ any = ["bash", "sh"] }`, `{ any = [22, 2222] }` |
| `any_ci` | case-insensitive equality | `{ any_ci = ["PowerShell"] }` |
| `glob` | shell glob (`*`, `?`, `[a-z]`, `{a,b}`, `**`). Note: `*` also matches `/`, so `/tmp/*` covers subdirectories | `{ glob = ["/home/*/.ssh/**"] }` |
| `regex` | Rust regex (RE2 syntax, linear time), unanchored | `{ regex = ["\\bbase64\\s+-d\\b"] }` |
| `prefix` / `suffix` | starts / ends with any | `{ suffix = [".service", ".timer"] }` |
| `contains` | case-insensitive substring of any | `{ contains = ["/dev/tcp/"] }` |
| `cidr` | IP inside any network | `{ cidr = ["10.0.0.0/8", "fc00::/7"] }` |
| `gt` / `lt` | numeric comparison | `{ lt = 1000 }` |
| `exists` | field present (true) or absent (false) | `{ exists = false }` |
| `not` | inverts the whole condition | `{ cidr = ["192.168.0.0/16"], not = true }` |

Several operators in one condition are AND-ed: `{ prefix = ["/home/"], suffix = [".sh"] }`.

**Regex tips.** TOML basic strings need doubled backslashes (`"\\s"`), or use literal strings (`'\s'`). Bound wildcards to one shell segment so a long command line containing many unrelated commands does not match across them: `\bshred\b[^;&|\n]*\s/var/log/` rather than `\bshred\b.*\s/var/log/`.

## Actions

| action | vigil-mon | vigil-guard |
|---|---|---|
| `alert` | tag event, raise severity, write to `alerts.jsonl` | log the hit, allow |
| `log` | tag and raise severity, no alert | log the hit, allow |
| `tag` | tag and raise severity, no alert (use for context, not detections) | log the hit, allow |
| `deny` | same as `log` | **deny** the exec (becomes `audit` in audit mode or for root) |
| `allow` | — | allow and stop evaluating (exceptions) |
| `drop` | discard the event entirely (noise filter) | ignored |

vigil-mon evaluates every rule and collects all hits; the event's severity becomes the maximum. A `drop` hit discards the event. vigil-guard stops at the **first** `allow` or `deny` rule in load order, which is why the exception file `10-asr.toml` lists its allow rules first.

## Testing rules

```bash
vigil-mon test-rules --rules ./my-rules /var/log/vigil/events.jsonl   # replay history
vigil-mon check --rules ./my-rules                                    # compile + count
vigil-guard simulate --actor-comm firefox /usr/bin/bash               # one decision
vigil-guard replay /var/log/vigil/events.jsonl -v                     # what enforce would block
```

Add a regression test for every rule you write: put a positive and a negative example event in a test (see `crates/vigil-core/src/rules.rs` tests), or keep a JSONL sample next to the rule and run `test-rules` in CI.

## Catalog

Every shipped rule is listed in the [rule catalog](rule-catalog.md).
