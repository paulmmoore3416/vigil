# Contributing

Thanks for helping. Bug reports, new detection rules and false-positive reports are the most valuable contributions.

- **Bug or false positive:** open an issue with the tool and version (`vigil-mon --version`), the distribution and kernel (`uname -r`), and the event JSON line. Scrub hostnames, usernames and IPs (use 192.0.2.x / 203.0.113.x).
- **New rule:** see [developer guide → adding a detection rule](docs/developer/development.md#adding-a-detection-rule). Include the ATT&CK id, a positive and a negative example, and how noisy it was on real history.
- **Code:** `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` and `python3 scripts/gen-rule-catalog.py --check` must pass. Keep sensors toolchain-free (no C or eBPF compiler in the default build).
- **Security issues:** do not open a public issue; see [SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is dual-licensed under MIT and Apache-2.0, like the rest of the project.
