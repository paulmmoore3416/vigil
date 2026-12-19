# Developer guide

## Build and test

```bash
cargo build                       # debug, all crates
cargo test --workspace            # 74 tests, ~10 s, no root needed
cargo clippy --workspace --all-targets
cargo fmt --all
cargo build --release             # thin LTO, panic=abort
python3 scripts/gen-rule-catalog.py --check   # docs in sync with rule packs
```

Toolchain: stable Rust ≥ 1.85. There are no system libraries to install: SQLite is bundled, age and TLS (rustls) are pure Rust, and nothing needs `clang`.

## Run everything as a normal user

Every path can be redirected, so the full pipeline runs unprivileged in a scratch directory (with degraded sensors):

```bash
export VIGIL_ETC=$PWD/config VIGIL_LOG=/tmp/v/log VIGIL_RUN=/tmp/v/run VIGIL_STATE=/tmp/v/state
mkdir -p /tmp/v/{log,run,state}
cargo run -p vigil-mon -- run --rules config/rules.d &
cargo run -p vigil-sentinel -- --rules config/sentinel.d run --listen 127.0.0.1:47199 &
cargo run -p vigil -- tail --rules-only
cp /bin/true /dev/shm/t && /dev/shm/t     # → VM-1002
```

vigil-guard's decision engine can be exercised without fanotify via `simulate` and `replay`.

## Workspace layout

```
crates/
  vigil-core/      shared library; start here
    event.rs       Event schema v1, Severity, EventKind
    procfs.rs      /proc readers (configurable root for tests)
    net.rs         /proc/net parsers, Cidr, is_private
    rules.rs       Matcher, Rule, RuleSet, Action, Verdict
    output.rs      JsonlWriter (rotation), AlertSink, Tail (tail -F)
    config.rs      paths, load_or_default, heartbeats
    assets.rs      man page + completion generation
  vigil-top/       model.rs (collector, heuristics) · app.rs (state, keys) · ui.rs (render)
  vigil-mon/       sensors/*.rs → pipeline.rs → sinks
  vigil-guard/     fan.rs (fanotify) · decide.rs (engine)
  vigil-sentinel/  record.rs · store.rs · correlate.rs · ingest.rs · integrations.rs · web.rs · ui/index.html
  vigil-laps/      gen.rs · vault.rs · main.rs
  vigil/           umbrella CLI
config/            default configs and rule packs (installed to /etc/vigil)
packaging/         install.sh, systemd units, PKGBUILD, desktop files, waybar
scripts/           doc generators
site/              GitHub Pages
```

## Conventions

- **Errors:** `anyhow` with `.context()` that names the path or operation. Sensors never panic on bad input: malformed `/proc` content is skipped.
- **No async in sensors.** Plain threads and bounded `sync_channel`s; only Sentinel's web server uses tokio (2 workers).
- **Schema changes:** adding optional fields to `Event` is fine; renaming or removing one requires bumping `SCHEMA_VERSION` and a migration note in the CHANGELOG.
- **Rule ids:** `VM-1xxx` process, `VM-2xxx` network, `VM-3xxx` file, `VM-4xxx` kernel, `VN-` noise, `VG-0xxx` guard allow, `VG-1xxx` guard deny, `VS-` correlation. Never reuse an id.
- **Tests that need privileges** must detect EPERM and skip, never fail. CI runs unprivileged.
- **Attacker-controlled strings** (comm, cmdline, paths, log text) must never reach a shell, SQL string concatenation or `innerHTML` unescaped.

## Adding a detection rule

1. Pick the file by category in `config/rules.d/`.
2. Write the rule ([language](../reference/rules.md)) with `description` and `mitre`.
3. Capture a positive event (`vigil tail` → copy the JSON line) into a fixture, and also a near-miss negative.
4. `vigil-mon test-rules --rules config/rules.d fixture.jsonl`.
5. Replay real history to measure noise: `vigil-mon test-rules --rules config/rules.d /var/log/vigil/events.jsonl | grep VM-XXXX | wc -l`.
6. `python3 scripts/gen-rule-catalog.py`.

## Adding a correlation rule

Same as above, with fixtures in vigil-sentinel's format and `vigil-sentinel --db /tmp/t.db --rules config/sentinel.d import vigil fixture.jsonl`, then `vigil-sentinel --db /tmp/t.db incidents`. Unit tests in `correlate.rs` show how to drive `Engine::feed` directly with synthetic records and timestamps.

## Adding a Sentinel source format

1. Add a variant to `config::Format`.
2. Write `record::from_<format>(line) -> Option<Record>`, putting the original line in `raw` and filling `ts`, `source`, `kind`, `severity`, `title` and `summary` at minimum.
3. Add it to `ingest::parse`.
4. Add tests with real sample lines (scrub IPs to documentation ranges such as 192.0.2.0/24 and 203.0.113.0/24).

## Adding an integration

Integrations receive `integrations::Notice` values on their own thread. Add a config struct to `IntegrationsConfig`, validate it in `validate()`, handle it in `worker()`, count outcomes in `IntegrationStats` and expose them in `web::metrics`. Never block the ingest thread.

## Release checklist

1. `cargo test --workspace && cargo clippy --workspace -- -D warnings`
2. `python3 scripts/gen-rule-catalog.py --check`
3. Bump `version` in the root `Cargo.toml` and `packaging/arch/PKGBUILD`, and update `CHANGELOG.md`.
4. Tag `vX.Y.Z` and push; CI builds release binaries and attaches them to the GitHub release.
