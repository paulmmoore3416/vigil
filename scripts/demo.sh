#!/usr/bin/env bash
# Try the Sentinel console with a synthetic 24-hour dataset; no root, nothing installed.
#   ./scripts/demo.sh            → http://127.0.0.1:47199
set -euo pipefail
cd "$(dirname "$0")/.."
D=${DEMO_DIR:-$(mktemp -d -t vigil-demo.XXXX)}
PORT=${DEMO_PORT:-47199}
cargo build -q --release -p vigil-sentinel
python3 scripts/demo-data.py "$D"
cat > "$D/sentinel.toml" <<TOML
db = "$D/sentinel.db"
listen = "127.0.0.1:$PORT"
rules = ["$PWD/config/sentinel.d"]
alerts = "$D/out-alerts.jsonl"
[[source]]
name = "vigil-mon"
format = "vigil"
path = "$D/events.jsonl"
[[source]]
name = "vigil-guard"
format = "vigil"
path = "$D/guard.jsonl"
[[source]]
name = "netguard"
format = "netguard"
path = "$D/alerts.log"
TOML
echo "Sentinel demo on http://127.0.0.1:$PORT (Ctrl-C to stop; data in $D)"
VIGIL_RUN="$D/run" VIGIL_LOG="$D" exec target/release/vigil-sentinel -c "$D/sentinel.toml" run
