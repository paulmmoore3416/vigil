# vigil-top: Process Explorer for the terminal

`vigil-top` answers "what is running, who started it, what is it talking to, and should I worry?" It reads `/proc` directly, has no daemon, and needs no configuration.

```bash
vigil-top                 # your processes in full detail, others partially
sudo vigil-top            # everything: exe paths, open files, sockets of all users
vigil-top -f '!'          # start with only suspicious processes shown
vigil-top --flat -i 500   # flat list, refresh every 500 ms
```

## Screen layout

- **Header:** CPU, memory, load, process count, number of flagged processes.
- **Process tree:** PID, user, CPU%, memory and command. Flagged rows are red with a ⚑ marker.
- **Detail pane** (`Enter`): tabs for General, Files, Sockets, Modules, Env and Ancestry.
- **Network view** (`2` or `n`): every socket with its owning process, state and direction.

## Keys

| Key | Action |
|---|---|
| `↑↓` / `j k` / `PgUp PgDn` / `g G` | move |
| `Enter` / `d` | toggle the detail pane |
| `Tab` / `Shift-Tab` | next / previous detail tab |
| `J` / `U` | scroll the detail pane |
| `/` | filter: substring of name, command, user or pid; `!` alone shows suspicious only |
| `!` | toggle suspicious-only |
| `s` | cycle sort (CPU, memory, PID, name, user) |
| `r` | reverse sort |
| `t` | tree / flat |
| `p` / `Space` | pause refresh |
| `h` | SHA-256 of the selected executable (copy it into VirusTotal or `vigil-sentinel query hash:`) |
| `x` `X` `S` `C` | send SIGTERM / SIGKILL / SIGSTOP / SIGCONT (asks to confirm with `y`) |
| `K` | show / hide kernel threads |
| `1` `2` | processes / network view |
| `?` / `F1` | help |
| `q` / `Esc` | back / quit |

## What gets flagged and why

| Flag | Why it matters |
|---|---|
| **deleted binary** | The program file was removed after start, a common way to hide a dropper. Package upgrades also cause it (`(deleted)` after `pacman -Syu`), so restart those services. |
| **runs from temp dir** | `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`: world-writable places where malware lands. |
| **memfd / fileless** | Executing from `memfd:` means there is no file on disk at all. |
| **name ≠ binary** | `comm` differs from the executable's file name, as when malware calls itself `kworker` or `sshd`. Known launchers and renamers (browsers, Electron, `exe` for container runtimes) are exempt. |
| **setuid outside system dirs** | A root-owned setuid binary outside `/usr` is a classic persistence and privilege-escalation trick. |
| **root from /home** | A root process executing a binary that lives in a user's home directory. |

Flags are hints, not verdicts. Open the Ancestry tab to see the chain that started the process, and the Sockets tab to see its connections.

## Scripting

```bash
vigil-top --json | jq '.processes | length'
vigil-top --json --suspicious | jq -r '.processes[] | "\(.pid) \(.exe) \(.flags)"'
```

`--json` prints one snapshot (processes and sockets) and exits. Combine it with `--filter`.

## Unprivileged vs root

As a normal user, other users' `exe`, `cwd`, file descriptors and environment are hidden by the kernel. Those processes still appear with name, user and CPU, but cannot be fully inspected. Run with `sudo` for the full picture.
