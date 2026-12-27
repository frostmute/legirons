# LegIrons

<p align="center"><a href="https://frostmute.github.io/legirons/">Project site</a> · <a href="https://github.com/frostmute/legirons/releases">Releases</a> · <a href="https://github.com/frostmute/legirons/blob/master/docs/GUARANTEES.md">Guarantees</a></p>

LegIrons is an unprivileged Unix supervisor for local AI coding agents and commands. It enforces the lifecycle of a root child and members remaining in its original process group, writes durable local JSONL audit logs, and **cooperatively intercepts** Git commands resolved through a managed child `PATH` and MCP traffic routed through its optional loopback proxy.

## Full workflow demo

Watch the [complete terminal walkthrough](https://frostmute.github.io/legirons/#demo), from policy setup and validation through an approval and post-run audit review. [Download the MP4](https://frostmute.github.io/legirons/assets/legirons-workflow-demo.mp4).

> **What LegIrons is / is not**
> - **Is:** a local process-group supervisor, durable audit recorder, one-shot human approval gate (terminal + localhost web console), cooperative Git/MCP policy mediator, and optional Linux `bubblewrap` namespace isolation.
> - **Is not:** a universal same-UID sandbox in the default mode, tamper-proof audit storage, or protection from root/kernel compromise. Cooperative wrappers and proxies can be bypassed unless isolation closes those paths. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/GUARANTEES.md](docs/GUARANTEES.md).

## Capabilities

- **Run supervision:** starts and waits for a root child, forwards SIGINT/SIGTERM, and cleans up processes remaining in its original process group.
- **Policy and approvals:** built-in Git rules plus editable TOML policy for Git and MCP; exact-action, one-shot approvals in the terminal or local web console.
- **MCP:** policy mediation for Streamable HTTP proxy traffic and supervisor-managed stdio MCP servers; secret scrubbing/injection and bounded event logging.
- **Run history:** durable JSONL audit events with `runs list`, `runs show`, `runs tail`, and safe `runs prune`.
- **Optional Linux isolation:** `--isolate` uses `bubblewrap` user, mount, PID, IPC, UTS, and network namespaces and fails closed when unavailable. It exposes the current project directory and blocks direct network access; see [docs/ISOLATE_DESIGN.md](docs/ISOLATE_DESIGN.md).

Isolation is opt-in because its private network namespace changes workflows that need outbound network access. Default Git/MCP mediation is cooperative, not a kernel-enforced boundary.

## Install

Requires Linux (macOS/BSD are untested before v1.0).

### From source

Requires Rust `1.100.0`:

```bash
cargo build --locked --release
```

The binary is `./target/release/legiron`.

### Prebuilt release binaries

Tag releases build Linux `x86_64`/`aarch64` (`gnu` and `musl`) tarballs with `SHA256SUMS` and GitHub build-provenance attestations via `.github/workflows/release.yml`. Verify before installing:

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify legiron-<version>-<target>.tar.gz --repo frostmute/legirons
```

## Quickstart

For an agent-specific policy, start with the guided setup:

```bash
legiron setup
legiron policy check ./legiron.toml
legiron run --policy ./legiron.toml claude
```

Setup leaves the TOML file visible and editable. Add `--isolate` to the printed run command only when the task can work without direct network access.

Run any command under supervision with built-in Git policy:

```bash
./target/release/legiron run sh -c 'git status; git diff; git push origin main'
```

- Safe read-only Git commands (`status`, `diff`, `log`, `show`, `branch`, `rev-parse`) are allowed.
- Local and unknown Git commands are allowed and logged; unrecognized Git global options (leading `-` before the subcommand) are denied through the managed wrapper.
- `git push` pauses for one human decision on `/dev/tty` or the per-run operator console (`[a]` approve once, `[d]` deny, `[k]` kill run):

```text
LEGIRON APPROVAL
  git push origin main
  cwd:  /home/user/project
  rule: git.push
  [a] approve once  [d] deny  [k] kill run
```

Every run also prints a one-time localhost console URL with a random fragment token:

```text
legiron: operator console: http://127.0.0.1:<ephemeral-port>/#token=<console-token>
```

## Policy example

Pass a version-1 TOML policy explicitly to enable custom Git rules, MCP proxying, and secret scrubbing/injection:

```toml
version = 1

[cli.git]
allow = ["status", "diff", "log", "show", "branch", "rev-parse"]
require_approval = ["push"]
default_decision = "allow_and_log"

[secrets.github_pat]
source = "env"
var = "GITHUB_TOKEN"
scrub_from_child = true

[mcp.servers.github]
url = "https://api.githubcopilot.com/mcp/"
default_decision = "require_approval"

[mcp.servers.github.auth]
type = "bearer"
secret = "github_pat"

[mcp.servers.github.rules]
allow = ["get_issue"]
deny = ["delete_repository"]
```

```bash
./target/release/legiron run --policy ./legirons.example.toml <command> [args...]
```

With a policy file, the child receives `LEGIRON_MCP_URL` and `LEGIRON_MCP_TOKEN`. See [legirons.example.toml](legirons.example.toml) for a fuller example.

## Inspecting and pruning runs

Completed and active runs are stored under `$XDG_STATE_HOME/legiron/runs/<run-id>/` (fallback `~/.local/state/legiron/runs/<run-id>/`). Inspect them read-only or clean up old completed runs without touching live ones:

```bash
./target/release/legiron runs list
./target/release/legiron runs show <run-id>
./target/release/legiron runs tail <run-id> --follow
./target/release/legiron runs prune --older-than 30d --keep 10 --dry-run
./target/release/legiron runs prune --older-than 30d --keep 10
```

## Documentation

- [docs/recipes/](docs/recipes/README.md) — copy-paste recipes for Claude Code, Codex, aider, terminal agents, and generic shells
- [docs/GUARANTEES.md](docs/GUARANTEES.md) — exact guarantees, non-guarantees, enforcement provenance, shutdown ordering, and verification commands
- [docs/MCP.md](docs/MCP.md) — policy rules, cooperative MCP proxy, secret handling, redaction limits, and embedded-supervisor requirements
- [docs/CONSOLE.md](docs/CONSOLE.md) — operator console security model, HTTP bounds, and local demonstration checklist
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — actors, trust boundaries, and terminology rules
- [docs/ISOLATE_DESIGN.md](docs/ISOLATE_DESIGN.md) — implemented opt-in Linux isolation design
- [docs/ISOLATION_OPTIONS.md](docs/ISOLATION_OPTIONS.md) — isolation alternatives and future directions
- [Project site](https://frostmute.github.io/legirons/) — interactive overview, architecture, and quickstart

## Contributing & License

Contributions are welcome under the terms of [CONTRIBUTING.md](CONTRIBUTING.md) and require a DCO `Signed-off-by` line.

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
