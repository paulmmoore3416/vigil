# vigil-respond and vigil-mcp: containment

`vigil-respond` is the service that acts on a threat. `vigil-mcp` lets an AI agent such as Claude investigate incidents and *ask* for those actions. Both are separate from Sentinel, which only watches.

| Action | What it does | Undo |
|---|---|---|
| `freeze` | suspends a process (SIGSTOP), keeping its memory as evidence | resumes it |
| `kill` | ends a process (SIGKILL) | not possible |
| `quarantine` | moves a file to `/var/lib/vigil/quarantine` (root-only) | puts it back, without setuid bits |
| `block-ip` | drops all traffic with a public address, in Vigil's own nftables table | unblocks it; blocks also expire (4 h by default) |

## Start

```bash
sudo systemctl enable --now vigil-respond     # starts in DRY-RUN
sudo vigil-respond status
```

In dry-run, requests are checked and logged, but nothing changes. When you are happy with what it would do, set `dry_run = false` in `/etc/vigil/respond.toml` and run `sudo systemctl restart vigil-respond`.

If you upgraded and kept your old `sentinel.toml`, add the `vigil-respond` source from `sentinel.toml.new` so that actions are searchable in **Hunt**. The **Response** tab works without it.

## Use it by hand

```bash
sudo vigil-respond freeze 4242 --reason "unknown binary in /tmp"
sudo vigil-respond quarantine /tmp/.x/updater
sudo vigil-respond block-ip 203.0.113.9 --ttl 3600
sudo vigil-respond undo 7
```

## Who may do what

- **Root** acts directly and approves requests.
- **Members of the `vigil` group** can only file requests. Add yourself with `sudo usermod -aG vigil $USER`, then log in again. Members can also learn the hash of files below `quarantine_roots`, so treat membership as trusted.
- **Everyone else** cannot reach the socket.

```bash
sudo vigil-respond status        # lists what is waiting
sudo vigil-respond show 12       # everything about one request
sudo vigil-respond approve 12    # or: deny 12
```

## Connect an AI agent (MCP)

Join the `vigil` group first, then:

```bash
claude mcp add vigil -- vigil-mcp
```

Any MCP client that can start a stdio server works the same way. Run it as your own user, not as root.

| Tools | |
|---|---|
| Investigate | `list_incidents`, `get_incident`, `search_records`, `process_story`, `security_overview`, `response_status` |
| Request | `request_freeze_process`, `request_kill_process`, `request_quarantine_file`, `request_block_ip`, `request_undo` |

There is no approve tool. If your agent can also run shell commands, do not let it use `sudo` without asking you: that would let it approve its own requests.

## Playbooks

Playbooks react to new Sentinel incidents. Three ship in `respond.toml`, all disabled.

- `enabled = true`: the playbook files a request and waits for you.
- `auto = true`: it acts at once, up to `max_auto_per_hour`. Beyond that it asks.

A playbook looks at an incident once, when it is created, and only if its activity is less than 10 minutes old. It can freeze, quarantine and block, but never kill. Source addresses can be forged, so be careful with automatic blocks, and put addresses you depend on in `allow_ips`.

## The Response tab

Sentinel's **Response** tab updates live. It shows what is waiting, what is in force, recent actions, playbooks, and the mean time from the first evidence to containment. It is read-only, because the console has no login. `/metrics` has `vigil_response_actions_total` and `vigil_response_current`.

## Safeguards

- System processes (`protected_exes`), SSH and GPG keys (`protected_paths`), private addresses and `allow_ips` are always refused.
- A process is identified by pid *and* start time, so a reused pid is never hit.
- A file is only moved if its content is still what was approved. Symlinks are not followed.
- Every request and outcome is logged in `/var/log/vigil/respond.jsonl`.

## Limits

- Freezing or killing affects one process, not its children.
- Blocking does not stop malware that uses many addresses.
- It cannot contain an attacker who already has root.
