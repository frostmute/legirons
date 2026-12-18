# Open Agent Control Plane

A small Rust launch/supervision prototype for an agent-independent control plane.
Working CLI name: `ma`. Design and scope: [MVP plan](docs/MVP_PLAN.md).

**This prototype is not a sandbox.** Your command inherits your environment,
credentials, filesystem/network access, and terminal. No approval or policy is
enforced. Killing the direct child does not guarantee its descendants stop.

## Build and run

Requires Rust/Cargo to build and a Unix host; Linux is the initial test platform.
macOS is unvalidated; Windows is not supported by this initial backend.

```sh
cargo build --locked --release
./target/release/ma --help
./target/release/ma run -- sh -c 'printf "hello from the child\n"'
./target/release/ma run crush
```

Crush must be installed separately. Its interactive compatibility still requires
the manual smoke test in [VALIDATION.md](docs/VALIDATION.md). End users will need
only the compiled binary once release packaging exists; no installer is published.

`ma run [--] <command> [args...]` launches the command directly. Agent flags are
forwarded, including `--help`. Shell syntax only runs when you explicitly launch
a shell. The current directory, environment, and stdin/stdout/stderr are inherited.

Lifecycle diagnostics go to stderr (including command arguments, which may contain
secrets). Stdout stays unmodified. Output is not captured, no persistent run ID is
created, and there is no dashboard yet. The PID is reported after spawn; diagnostics
may interleave with the initial TUI render.

## Stop behavior

Terminal Ctrl-C reaches the existing foreground process group. The supervisor
stays alive to observe the child's exit; it does not duplicate that SIGINT.
An agent may handle Ctrl-C without exiting. SIGINT addressed only to `ma` is not
forwarded; use SIGTERM for programmatic shutdown.

Send SIGTERM or SIGHUP to the supervisor PID to forward that signal to the direct
child. After two seconds it sends SIGKILL if the child still runs, then reaps it.
Supervisor SIGKILL/crashes and escaping descendants are not contained. Terminal
restoration after forcibly killing a TUI is not guaranteed; `stty sane` may be
needed. A real emergency stop domain belongs to a later milestone.

Exit codes: child code unchanged, signal termination 128+signal, CLI error 2,
supervisor/other launch failure 125, permission error 126, missing command 127.

## Verify

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
python3 tests/supervisor_checks.py target/debug/ma
```

Python is only a development test dependency. The checks include an actual PTY,
signal forwarding, forced termination, literal argv, non-UTF-8 bytes, and I/O.
See [validation evidence](docs/VALIDATION.md) for the environment and limitations.

## Scope

This implements the M0 skeleton and M1 launcher baseline. M2 adds run IDs and JSONL,
M3 the embedded local UI, M4 operator stop, then Git observation/approval. Wrappers
alone cannot meet non-bypassable approval; the plan retains a separate enforcement
gate before declaring the full MVP complete.

Open-source licensing is still to be selected by the project owner before public
distribution. The repository name and `ma` command are provisional.
