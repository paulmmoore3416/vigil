# Waybar module

Add to `~/.config/waybar/config.jsonc` (and `"custom/vigil"` to a modules list):

```jsonc
"custom/vigil": {
  "exec": "vigil waybar --interval 10",
  "return-type": "json",
  "format": "{}",
  "on-click": "xdg-open http://127.0.0.1:47190",
  "on-click-right": "xdg-terminal-exec vigil tail -n 50"
}
```

and to `~/.config/waybar/style.css`:

```css
#custom-vigil.ok       { color: @foreground; }
#custom-vigil.alert    { color: #f46f7a; }
#custom-vigil.degraded { color: #e0b060; }
```

States: `ok` (all enabled components have a fresh heartbeat), `alert` (high-severity
Vigil alerts in the last 24 h, count shown), `degraded` (an enabled component is not
reporting; names shown).
