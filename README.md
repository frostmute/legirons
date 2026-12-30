# LegIrons

<p align="center"><a href="https://frostmute.github.io/legirons/">Project site</a> · <a href="https://github.com/frostmute/legirons/releases">Releases</a> · <a href="https://github.com/frostmute/legirons/blob/master/docs/GUARANTEES.md">Guarantees</a></p>

<p align="center">
  <a href="https://frostmute.github.io/legirons/">
    <img src="site/assets/legirons-hero.png" alt="LegIrons — Put local agents in irons." width="100%" />
  </a>
</p>

LegIrons is an unprivileged Unix supervisor for local AI coding agents and commands. It enforces the lifecycle of a root child and members remaining in its original process group, writes durable local JSONL audit logs, and **cooperatively intercepts** CLI tools (`git`, `gh`, `npm`, `cargo`, `kubectl`, `terraform`, plus custom `[cli.<tool>]` rules) resolved through a managed child `PATH` and MCP traffic routed through its optional loopback proxy (Streamable HTTP and supervisor-managed `stdio` servers).

## Full workflow demo

<p align="center">
  <a href="https://frostmute.github.io/legirons/#demo">
    <img src="site/assets/legirons-workflow-demo.gif" alt="LegIrons terminal workflow demo: setup, policy check, one-shot approval, and post-run audit review." width="100%" />
  </a>
</p>

Watch the [complete terminal walkthrough](https://frostmute.github.io/legirons/#demo) with full controls, from policy setup and validation through an approval and post-run audit review. [Download the 1080p MP4](https://frostmute.github.io/legirons/assets/legirons-workflow-demo.mp4).

> **What LegIrons is / is not**
> - **Is:** a local process-group supervisor, durable audit recorder, one-shot human approval gate (terminal + localhost web console), cooperative CLI/MCP policy mediator, and optional Linux `bubblewrap` namespace isolation.
> - **Is not:** a universal same-UID sandbox in the default mode, tamper-proof audit storage, or protection from root/kernel compromise. Cooperative wrappers and proxies can be bypassed unless isolation closes those paths. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/GUARANTEES.md](docs/GUARANTEES.md).

## Capabilities

- **Run supervision:** starts and waits for a root child, forwards SIGINT/SIGTERM, and cleans up processes remaining in its original process group.
- **CLI policy and approvals:** built-in conservative profiles for `git`, `gh`, `npm`, `cargo`, `kubectl`, and `terraform` plus editable TOML `[cli.<tool>]` rules; exact-action, one-shot approvals in the terminal or local web console, with opt-in desktop notifications (`--notify`) and terminal bell (`--bell`).
- **MCP and secrets:** policy mediation (including policy `version = 2` JSON-pointer `arg_rules`) for Streamable HTTP proxy traffic and supervisor-managed `stdio` MCP servers; secrets loaded from `env`, `file`, `command`, or `keychain` with child scrubbing, zeroization, and literal redaction.
- **Policy tooling and run history:** `legiron setup`, `init`, `policy check [--check-secrets]`, and `policy explain` for CLI tools or MCP calls; durable JSONL audit events with `runs list`, `runs show` (with post-run review), `runs tail`, and safe `runs prune`.
- **Optional Linux isolation:** `--isolate` uses `bubblewrap` user, mount, PID, IPC, UTS, and network namespaces and fails closed when unavailable. It exposes only the current project directory, blocks direct network access, overlays `/usr/bin/git` and dedicated non-symlink `/usr/bin/<tool>` binaries, and bridges MCP over a Unix socket; see [docs/ISOLATE_DESIGN.md](docs/ISOLATE_DESIGN.md).

Isolation is opt-in because its private network namespace changes workflows that need outbound network access. Default CLI/MCP mediation is cooperative, not a kernel-enforced boundary.

## Install

Linux only. macOS and WSL are deferred until after a Linux v1.0. `v0.2.x` is best-effort, before 1.0.

### Prebuilt binary

Use the `gnu` tarball on glibc distros (Debian, Ubuntu, Fedora). Use `musl` only if you need it. Other targets: `aarch64-unknown-linux-gnu` and `*-unknown-linux-musl`. Archives, checksums, and build attestations are on the [v0.2.0 release](https://github.com/frostmute/legirons/releases/tag/v0.2.0).

```bash
ver=v0.2.0
target=x86_64-unknown-linux-gnu
dir="${HOME}/.cache/legiron"
mkdir -p "${dir}" "${HOME}/.local/bin"
curl -fsSL -o "${dir}/legiron-${ver}-${target}.tar.gz" \
  "https://github.com/frostmute/legirons/releases/download/${ver}/legiron-${ver}-${target}.tar.gz"
curl -fsSL -o "${dir}/SHA256SUMS" \
  "https://github.com/frostmute/legirons/releases/download/${ver}/SHA256SUMS"
( cd "${dir}" && sha256sum -c SHA256SUMS --ignore-missing )
tar -xzf "${dir}/legiron-${ver}-${target}.tar.gz" -C "${dir}"
install -m 755 "${dir}/legiron-${ver}-${target}/legiron" "${HOME}/.local/bin/legiron"
```

If `legiron` is not found, add `${HOME}/.local/bin` to `PATH`.

Optional attestation check, after [installing the GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify "${dir}/legiron-${ver}-${target}.tar.gz" --repo frostmute/legirons
```

### From source

Requires Rust `1.100.0`:

```bash
cargo build --locked --release
```

The binary is `./target/release/legiron`.

## Try it in ten minutes

No agent account. From a git checkout, built-in Git policy allows `status` and `diff` and stops `push`:

```bash
legiron run sh -c 'git status; git diff; git push origin HEAD'
legiron runs show latest
```

At the prompt, `a` approves that exact command once, `d` denies it, and `k` kills the run. The same decision is on the one-time localhost console URL the run prints.

Trial reports go on the pinned issue: [#65](https://github.com/frostmute/legirons/issues/65). Do not put vulnerability details there. Use Security → Report a vulnerability. Other questions can use [Discussions](https://github.com/frostmute/legirons/discussions).

An agent is the second step, not the first. See [docs/recipes/](docs/recipes/README.md).

## Quickstart

For an agent-specific policy, start with the guided setup:

```bash
legiron setup
legiron policy check ./legiron.toml
legiron policy explain ./legiron.toml gh pr merge 42
legiron run --policy ./legiron.toml claude
```

Setup leaves the TOML file visible and editable. Add `--isolate` to the printed run command only when the task can work without direct network access.

Run any command under supervision with built-in Git policy:

```bash
legiron run sh -c 'git status; git diff; git push origin main'
```

- Safe read-only Git commands (`status`, `diff`, `log`, `show`, `branch`, `rev-parse`) are allowed.
- Stricter built-in defaults require approval for `push`, force-pushes, destructive local ops (`reset --hard`, `clean -f`, `branch -D`, `stash drop|clear`, `reflog expire`, `gc --prune=now`, `filter-branch`, `filter-repo`, `checkout|restore -- .`), and inline/shell aliases; unrecognized Git global options are denied (`git.unknown_global_option`).
- Built-in profiles for `gh`, `npm`, `cargo`, `kubectl`, and `terraform` similarly allow read-only commands and require approval for state-changing operations (such as `gh pr merge`, `npm publish`, `cargo publish`, `kubectl delete|apply`, and `terraform apply|destroy`).
- Sensitive commands pause for one human decision on `/dev/tty` or the per-run operator console (`[a]` approve once, `[d]` deny, `[k]` kill run):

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

Pass a version-1 or version-2 TOML policy explicitly to enable custom CLI tool rules, MCP proxying (`http` or `stdio`), argument-level `arg_rules`, and secret loading/scrubbing/injection (`env`, `file`, `command`, or `keychain`):

```toml
version = 2

[cli.git]
allow = ["status", "diff", "log", "show", "branch", "rev-parse"]
require_approval = ["push", "push.force"]
default_decision = "allow_and_log"

[cli.gh]
allow = ["pr list", "pr view"]
require_approval = ["pr merge"]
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

[[mcp.servers.github.arg_rules]]
tool = "push_files"
decision = "deny"
when = { path = "/branch", eq = "main" }
```

```bash
./target/release/legiron run --policy ./legirons.example.toml <command> [args...]
```

With a policy file, the child receives `LEGIRON_MCP_URL` and `LEGIRON_MCP_TOKEN`. See [legirons.example.toml](legirons.example.toml) for a fuller example including `command`/`keychain` secret helpers and `stdio` MCP servers.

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

- [Call for testers](https://github.com/frostmute/legirons/issues/65) — how to try `v0.2.0` and what to report
- [docs/recipes/](docs/recipes/README.md) — copy-paste recipes for Claude Code, Codex, aider, terminal agents, and generic shells
- [docs/GUARANTEES.md](docs/GUARANTEES.md) — exact guarantees, non-guarantees, enforcement provenance, shutdown ordering, and verification commands
- [docs/MCP.md](docs/MCP.md) — policy rules, cooperative MCP proxy, secret handling, redaction limits, and embedded-supervisor requirements
- [docs/CONSOLE.md](docs/CONSOLE.md) — operator console security model, HTTP bounds, and local demonstration checklist
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — actors, trust boundaries, and terminology rules
- [docs/ISOLATE_DESIGN.md](docs/ISOLATE_DESIGN.md) — implemented opt-in Linux isolation design
- [docs/ISOLATION_OPTIONS.md](docs/ISOLATION_OPTIONS.md) — isolation alternatives and future directions
- [Project site](https://frostmute.github.io/legirons/) — interactive overview, architecture, and quickstart

## Acknowledgements

LegIrons is built from scratch without vendored third-party application code, standing on the following open-source crates, tools, and standards:

- **Rust crates** ([Cargo.toml](Cargo.toml)): [`clap`](https://crates.io/crates/clap), [`serde`](https://crates.io/crates/serde), [`serde_json`](https://crates.io/crates/serde_json), [`toml`](https://crates.io/crates/toml), [`anyhow`](https://crates.io/crates/anyhow), [`rustls`](https://crates.io/crates/rustls), [`ureq`](https://crates.io/crates/ureq), [`libc`](https://crates.io/crates/libc), [`sha2`](https://crates.io/crates/sha2), [`subtle`](https://crates.io/crates/subtle), [`uuid`](https://crates.io/crates/uuid), [`zeroize`](https://crates.io/crates/zeroize), [`dirs`](https://crates.io/crates/dirs), [`jiff`](https://crates.io/crates/jiff), and [`tempfile`](https://crates.io/crates/tempfile) (dev). See `Cargo.lock` and [deny.toml](deny.toml) for the full dependency graph and license checks.
- **System & protocol building blocks:** [`bubblewrap`](https://github.com/containers/bubblewrap) (`bwrap`) for opt-in Linux namespace isolation, the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) and its [Python SDK](https://github.com/modelcontextprotocol/python-sdk) (used in CI smoke tests), and platform credential helpers (`secret-tool` / libsecret on Linux, `security` on macOS).
- **Tooling & standards:** [Keep a Changelog](https://keepachangelog.com/), [Semantic Versioning](https://semver.org/), [Developer Certificate of Origin](https://developercertificate.org/), [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny), GitHub Actions build-provenance attestations, and the showcase site webfonts (`Space Grotesk`, `Inter`, and `JetBrains Mono`).

## Contributing & License

Contributions are welcome under the terms of [CONTRIBUTING.md](CONTRIBUTING.md) and require a DCO `Signed-off-by` line.

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
