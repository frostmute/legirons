# Contributing to LegIrons

Thank you for contributing to LegIrons.

## Development setup

The repository pins its Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml) (`1.100.0` with `clippy` and `rustfmt`).

Run the full verification suite before opening a pull request:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets -- --test-threads=1
cargo build --locked --release
```

`--test-threads=1` is required because several integration tests exercise process groups, signals, and process-global environment variables.

## Wording rule: do not overclaim guarantees

LegIrons is an unprivileged same-UID supervisor, **not** a sandbox. Follow the exact terminology in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/GUARANTEES.md](docs/GUARANTEES.md):

- Use **observed**, **intercepted**, **blocked through the managed tool path**, and **terminated within the original process group**.
- Do **not** describe the current design as sandboxed, fully contained, tamper-proof, or impossible to bypass.
- Any change affecting security boundaries, shutdown ordering, or approval semantics must update `docs/GUARANTEES.md` and `docs/THREAT_MODEL.md` in the same PR.

## Developer Certificate of Origin (DCO)

Contributions require a `Signed-off-by` line certifying compliance with the [Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s -m "fix: describe your change"
```

CI checks that every commit in a pull request carries a `Signed-off-by:` trailer.

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in LegIrons shall be dual-licensed under **MIT OR Apache-2.0**, without any additional terms or conditions.
