# vigil: the umbrella command

```bash
vigil                 # = vigil status
vigil status          # component health, counters, open incidents
vigil tail [opts]     # live, coloured event stream (mon + guard)
vigil doctor          # installation and configuration check with fixes
vigil open            # open the Sentinel console
vigil waybar          # JSON status line for a Waybar custom module
vigil bridge          # forward Vigil alerts into NetGuard (service: vigil-netguard-bridge)
vigil completions zsh # print completions (install.sh already installs them)
```

## `vigil tail`

| Option | Meaning |
|---|---|
| `-n 50` | show the last 50 events first |
| `-m medium` | minimum severity |
| `-k process_exec -k net_connect` | only these kinds (repeatable) |
| `-r` / `--rules-only` | only events that matched a rule |

```
19:49:16 info     mon   process_exec        exec /usr/bin/sleep[4131797] by usbkey-watch[3167]: sleep 1
19:49:21 high     mon   net_connect         python3[5120] → 192.0.2.1:4444 [VM-2001]
19:49:30 high     guard exec_decision       DENY /dev/shm/x by bash[4012] [VG-1001]
```

## `vigil doctor`

It checks that the binaries are on `PATH`, that the configuration files exist, that each component's own `check` passes, which units are enabled, whether LAPS has an escrow key, and whether the NetGuard bridge is running where NetGuard exists. Every failure prints its fix:

```
  ✓ vigil-mon on PATH
  ✗ vigil-guard.service enabled
      fix: sudo systemctl enable --now vigil-guard.service
  ✗ vigil-laps has an escrow public key
      fix: vigil-laps keygen --out /run/media/$USER/USBKEY/vigil-laps.key, then add the age1… key to /etc/vigil/laps.toml
```

## `vigil waybar`

Prints `{"text","tooltip","class","alt"}` every `--interval` seconds (default 10):

| class | Meaning |
|---|---|
| `ok` | every enabled component has a heartbeat under 60 s |
| `alert` | high-severity Vigil alerts in the last 24 h (count shown) |
| `degraded` | an enabled component is not reporting (names shown) |

Setup: `packaging/waybar/README.md`.
