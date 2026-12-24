#!/usr/bin/env bash
# Remove Vigil binaries, units, man pages and completions.
# Configuration (/etc/vigil), logs (/var/log/vigil) and state, including the LAPS
# escrow in /var/lib/vigil/laps and quarantined files, are KEPT unless you pass --purge.
set -euo pipefail
[[ $EUID == 0 ]] || exec sudo "$0" "$@"
PREFIX=${PREFIX:-/usr/local}
UNITS=(vigil-respond.service vigil-guard.service vigil-mon.service vigil-sentinel.service vigil-laps.timer vigil-laps.service vigil-netguard-bridge.service)
systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
for u in "${UNITS[@]}"; do rm -f "/etc/systemd/system/$u"; done
systemctl daemon-reload
nft delete table inet vigil_respond 2>/dev/null || true
for b in vigil vigil-top vigil-mon vigil-guard vigil-sentinel vigil-laps vigil-respond vigil-mcp; do
  rm -f "$PREFIX/bin/$b" "/usr/share/bash-completion/completions/$b" "/usr/share/zsh/site-functions/_$b" "/usr/share/fish/vendor_completions.d/$b.fish"
done
rm -f "$PREFIX"/share/man/man1/vigil*.1 /usr/share/applications/vigil-*.desktop
if [[ ${1:-} == --purge ]]; then
  read -rp "Delete /etc/vigil, /var/log/vigil and /var/lib/vigil (including escrowed LAPS passwords and quarantined files)? [y/N] " a
  [[ $a == y ]] && rm -rf /etc/vigil /var/log/vigil /var/lib/vigil /run/vigil
fi
echo "Vigil removed."
