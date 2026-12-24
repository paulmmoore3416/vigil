#!/usr/bin/env bash
# Vigil installer: builds release binaries, installs binaries, configs (never
# overwriting yours), rule packs, systemd units, man pages and completions.
#
#   ./packaging/install.sh                # build as you, then sudo to install
#   ./packaging/install.sh --no-build     # install already-built target/release
#   ./packaging/install.sh --enable       # also enable+start mon, sentinel, laps timer
#                                         # (vigil-guard is never auto-enabled: run it
#                                         #  in audit mode first, see docs/guides/vigil-guard.md)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
PREFIX=${PREFIX:-/usr/local}
BUILD=1 ENABLE=0
for a in "$@"; do
  case $a in
    --no-build) BUILD=0 ;;
    --enable) ENABLE=1 ;;
    -h|--help) sed -n 2,10p "$0"; exit 0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
BINS=(vigil vigil-top vigil-mon vigil-guard vigil-sentinel vigil-laps vigil-respond vigil-mcp)

if [[ $BUILD == 1 ]]; then
  if [[ $EUID == 0 && -n ${SUDO_USER:-} ]]; then
    sudo -u "$SUDO_USER" -- bash -lc "cd '$ROOT' && cargo build --release --locked"
  else
    cargo build --release --locked
  fi
fi
for b in "${BINS[@]}"; do [[ -x target/release/$b ]] || { echo "missing target/release/$b — build first" >&2; exit 1; }; done

if [[ $EUID != 0 ]]; then exec sudo PREFIX="$PREFIX" "$0" --no-build $([[ $ENABLE == 1 ]] && echo --enable); fi

echo "==> binaries → $PREFIX/bin"
install -Dm755 -t "$PREFIX/bin" "${BINS[@]/#/target/release/}"

echo "==> man pages and shell completions"
ASSETS=$(mktemp -d); trap 'rm -rf "$ASSETS"' EXIT
for b in "${BINS[@]}"; do VIGIL_GEN_ASSETS=$ASSETS "target/release/$b"; done
install -Dm644 -t "$PREFIX/share/man/man1" "$ASSETS"/man1/*.1
install -Dm644 -t /usr/share/bash-completion/completions "$ASSETS"/completions/bash/*
install -Dm644 -t /usr/share/zsh/site-functions "$ASSETS"/completions/zsh/*
install -Dm644 -t /usr/share/fish/vendor_completions.d "$ASSETS"/completions/fish/*

echo "==> configuration → /etc/vigil (existing files kept; new defaults saved as *.new)"
install -dm755 /etc/vigil
for f in mon guard sentinel laps respond; do
  if [[ -e /etc/vigil/$f.toml ]]; then
    cmp -s "config/$f.toml" "/etc/vigil/$f.toml" || install -Dm644 "config/$f.toml" "/etc/vigil/$f.toml.new"
  else
    install -Dm644 "config/$f.toml" "/etc/vigil/$f.toml"
  fi
done
chmod 600 /etc/vigil/laps.toml
# Rule packs are versioned with the code: shipped files are replaced, your own
# files (any other name, e.g. 90-local.toml) are left alone.
for d in rules.d guard.d sentinel.d; do
  install -dm755 "/etc/vigil/$d"
  install -m644 -t "/etc/vigil/$d" config/$d/*.toml
done

echo "==> group vigil (may request, not approve, response actions)"
getent group vigil >/dev/null || groupadd --system vigil

echo "==> state and log directories"
install -dm750 /var/log/vigil
install -dm700 /var/lib/vigil

echo "==> systemd units"
install -Dm644 -t /etc/systemd/system packaging/systemd/*.service packaging/systemd/*.timer
systemctl daemon-reload

echo "==> desktop entries"
install -Dm644 -t /usr/share/applications packaging/desktop/*.desktop

if [[ $ENABLE == 1 ]]; then
  systemctl enable --now vigil-mon.service vigil-sentinel.service vigil-laps.timer
  [[ -d /var/log/netguard ]] && systemctl enable --now vigil-netguard-bridge.service
fi

cat <<MSG

Vigil installed. Next steps:
  sudo vigil doctor                          # check everything
  sudo systemctl enable --now vigil-mon vigil-sentinel
  xdg-open http://127.0.0.1:47190            # Sentinel console
  sudo systemctl enable --now vigil-guard    # starts in AUDIT mode (logs, never blocks)
  sudo systemctl enable --now vigil-respond  # starts in DRY-RUN (records, never acts)
  vigil-laps keygen --out /path/on/usb/vigil-laps.key   # then edit /etc/vigil/laps.toml
MSG
