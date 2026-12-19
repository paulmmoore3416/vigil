# Getting started

This guide takes a fresh Linux machine to a fully running Vigil in about ten minutes.

## 1. Check the kernel

```bash
zgrep -E 'CONFIG_PROC_EVENTS|CONFIG_FANOTIFY_ACCESS_PERMISSIONS|CONFIG_NF_CONNTRACK_EVENTS' /proc/config.gz
```

All three should be `=y`. Every mainstream distribution kernel (Arch, Fedora, Debian, Ubuntu) has them. Without them Vigil falls back where it can: `/proc` polling for processes, plain inotify for files, and no exec enforcement.

## 2. Install

### From source (any distribution)

```bash
# Rust toolchain, if you do not have one
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

git clone https://github.com/paulmmoore3416/vigil
cd vigil
./packaging/install.sh
```

The installer builds as your user, then uses `sudo` to install:

- binaries in `/usr/local/bin`
- configuration in `/etc/vigil` (your existing files are kept; new defaults arrive as `*.toml.new`)
- rule packs in `/etc/vigil/{rules.d,guard.d,sentinel.d}`
- hardened systemd units, man pages (`man vigil-mon`), bash/zsh/fish completions, and desktop launchers

### Arch Linux package

```bash
cd packaging/arch && makepkg -si
```

## 3. Check the installation

```bash
sudo vigil doctor
```

Every ✗ line comes with the exact command that fixes it.

## 4. Start the services

```bash
sudo systemctl enable --now vigil-mon        # telemetry
sudo systemctl enable --now vigil-sentinel   # SIEM + console
sudo systemctl enable --now vigil-laps.timer # password rotation (after step 6)
vigil status
```

```
Vigil  ws1
  ● vigil-mon       running, heartbeat 4s ago
  ○ vigil-guard     not running
  ● vigil-sentinel  running, heartbeat 2s ago
  ● vigil-laps      timer scheduled

  mon     rules 43  alerts 0  drops 0  process_exec=812 net_connect=40 …
  sentinel 0 open incident(s) — http://127.0.0.1:47190
```

## 5. Look around

| Do | Command |
|---|---|
| Explore processes | `sudo vigil-top` (press `?` for keys) |
| Watch events live | `vigil tail` · `vigil tail --rules-only` · `vigil tail -k net_connect` |
| Open the console | `vigil open` or the **Vigil Sentinel** launcher |
| Hunt | Console → Hunt → `severity>=medium since:24h` |

Trigger a harmless detection to see the whole pipeline work:

```bash
cp /bin/true /dev/shm/vigil-test && /dev/shm/vigil-test; rm /dev/shm/vigil-test
vigil tail -n 20 --rules-only     # VM-1002 "Execution from a temporary directory"
```

## 6. Turn on the optional parts

- **Exec prevention:** [vigil-guard guide](vigil-guard.md). Run it in audit mode for a week first.
- **Password rotation:** [vigil-laps guide](vigil-laps.md). Generate the escrow key on removable media.
- **Phone notifications, SIEM forwarding, CrowdSec bans, Grafana:** [integrations](integrations.md).
- **Waybar indicator:** `packaging/waybar/README.md`.

## Uninstall

```bash
./packaging/uninstall.sh            # keeps config, logs and LAPS escrow
./packaging/uninstall.sh --purge    # asks, then removes everything
```
