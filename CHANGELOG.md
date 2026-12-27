# Changelog

All notable changes to LegIrons are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Added
- Guided agent setup (`legiron setup [--profile generic|claude-code|codex] [--output <path>] [--edit] [--isolate]`), console enforcement explanations, and post-run review summary in `legiron runs show` (#62).
- Generalized policy-driven CLI interception (`[cli.<tool>]`, built-in profiles for `gh`, `npm`, `cargo`, `kubectl`, and `terraform` alongside `git`, multicall symlinks, `LEGIRON_WRAPPED_TOOLS`, `enforcement.cli_tools` manifest entries, `policy explain` support for CLI tools, and `--isolate` overlays for dedicated non-symlink binaries) (#20).
- Additional secret sources: `source = "command"` (argv-only, no shell, configurable `timeout_secs`, 16 KiB cap, single trailing newline/CRLF strip, fail-closed error/timeout handling) and `source = "keychain"` (`secret-tool` on Linux, `security` on macOS) with existing validation, zeroization, and redaction (#23).
- Policy tooling: `legiron init [--profile generic|claude-code|codex]`, `legiron policy check <file> [--check-secrets] [--json]`, and `legiron policy explain <file> <<tool> ... | mcp <server> <tool> [args-json]> [--json]` (#15).
- Integration recipes under `docs/recipes/` for Claude Code, OpenAI Codex CLI, aider/terminal agents, and generic shells (#17).
- Opt-in desktop approval notifications (`--notify` via `notify-send`/`osascript`) and terminal bell (`--bell`) with secret redaction, URL fragment stripping, and non-fatal failure logging (#16).
- Release packaging workflow `.github/workflows/release.yml` for Linux `x86_64`/`aarch64` (`gnu`/`musl`) with SHA-256 checksums and GitHub build-provenance attestations (#18).
- Stdio MCP server support (`transport = "stdio"`) spawned and process-group managed by the supervisor with `secret_env` injection (#19).
- Argument-level MCP policy rules (`arg_rules` with JSON pointer `eq`, `in`, `glob`, `lt`, `gt`, policy `version = 2` compatible with `version = 1`), failing closed on type mismatches (#22).
- Opt-in `--isolate` Linux bubblewrap design (`docs/ISOLATE_DESIGN.md`), fail-closed launcher (`src/isolate.rs`), `/usr/bin/git` read-only overlay, Unix-socket-to-loopback MCP bridge, and live namespace regression tests (`tests/isolate.rs`) (#24).
- Read-only `legiron runs list`, `legiron runs show <run-id>`, and `legiron runs tail <run-id>` commands for inspecting stored runs (#45).
- Showcase website under `site/` with workflow demo video, GitHub Pages deployment workflow `.github/workflows/pages.yml`, README hero screenshot and inline demo GIF, Acknowledgements section, and DCO attestation doc (#41, #63).

### Changed
- Stricter built-in Git defaults: force-pushes (`push.force`), destructive local ops (`reset.hard`, `clean.force`, `branch.delete_force`, `stash.drop`, `stash.clear`, `reflog.expire`, `gc.prune_now`, `filter-branch`, `filter-repo`, `checkout.discard`, `restore.discard`), and inline `-c alias.*` expansions / shell aliases (`alias.shell`) now require approval by default (#21).
- Redesigned the embedded operator console UI to match the showcase Live Gate interface (#44).
- Managed Git classifier now recognizes `--no-advice`, `--no-lazy-fetch`, and `--attr-source` before a subcommand (#53).
- Upgraded dependencies: `serde` `1.0.230`, `toml` `1.2.3+spec-1.1.0`, `rustls` `0.23.49`, `uuid` `1.30.0`, `actions/configure-pages` `6`, `actions/upload-pages-artifact` `5`, `actions/deploy-pages` `5`, `actions/upload-artifact` `7`, `actions/download-artifact` `8`, `actions/attest-build-provenance` `4` (#46–#52, #57–#60).

### Security
- Terminal approval prompts redact secrets before escaping control and bidirectional formatting characters in request fields, and discard decision lines longer than 64 bytes (#53).
- Unrecognized Git global options are denied through the managed wrapper (`git.unknown_global_option`), including when a custom policy is supplied (#53).

### Fixed
- Stabilized flaky root-exit timing tests in `tests/approval.rs` (#43) and `root_exit_closes_authorization_gate_before_approved_handler_can_allow`.
- Increased timeout margin in `mcp::tests::immediate_address_failure_preserves_remaining_connect_budget` to handle Linux TCP SYN retransmission backoff cleanly.

## [0.1.0] - 2026-12-19

First tagged release of LegIrons (`legiron`), including the core unprivileged Unix supervisor, cooperative Git/MCP policy mediation, operator console, and Phase 0 cleanup.

### Added
- Unprivileged Unix supervisor with `setpgid` root launch, signal forwarding (SIGINT/SIGTERM), and bounded TERM/KILL cleanup for original process-group members.
- Cooperative managed-`PATH` Git wrapper with deterministic policy classification and one-shot FIFO human approvals.
- Authenticated per-run localhost operator console with embedded HTML/CSS/JS assets and shared terminal/web approval coordinator.
- Cooperative loopback MCP Streamable HTTP proxy, named secret loading/scrubbing, literal secret redaction, cancellable DNS resolution, and `mcp.completed` audit records.
- Retained-`O_APPEND` durable `events.jsonl` audit log with `sync_data` causal ordering and structured enforcement provenance in `metadata.json`.
- Linux CI workflow (Ubuntu 22.04/24.04 + `aarch64-unknown-linux-gnu`), `cargo-deny`, Dependabot, DCO verification, and official MCP Python SDK smoke test.
- `legiron runs prune [--older-than 30d] [--keep N] [--dry-run]` command with exclusive `run.lock` live-run protection and strict non-recursive cleanup.
- Dual license (`MIT OR Apache-2.0`), `CONTRIBUTING.md`, `SECURITY.md`, and DCO contribution workflow.
- Split documentation into a concise `README.md` quickstart plus `docs/GUARANTEES.md`, `docs/CONSOLE.md`, and `docs/MCP.md`.

### Changed
- Renamed the crate, binary, environment variables, and state directory under `legiron` (display name **LegIrons**):
  - Binary/crate: `ma` / `legirons` -> `legiron` (no `ma` alias)
  - Environment variables: `MA_MCP_URL` -> `LEGIRON_MCP_URL`, `MA_MCP_TOKEN` -> `LEGIRON_MCP_TOKEN`, `LEGIRONS_CONTROL_SOCKET` -> `LEGIRON_CONTROL_SOCKET`, `LEGIRONS_RUN_TOKEN` -> `LEGIRON_RUN_TOKEN`
  - Internal resolver flag: `--legirons-internal-resolve` -> `--legiron-internal-resolve`
  - State directory: `~/.ma/runs/<run-id>/` -> `$XDG_STATE_HOME/legiron/runs/<run-id>/` (fallback `~/.local/state/legiron/runs/<run-id>/`)
- Derived CLI `--version` from `Cargo.toml` instead of hardcoding it.
- Refactored `Supervisor::run_with_approval_audit_and_lifecycle` into explicit `prepare_run`, `spawn_and_start_services`, `wait_for_root_exit`, and `shutdown_run` phases.
- Renamed milestone-based integration tests to feature-based names (`git_wrapper`, `audit_log`, `approval`, `approval_control`, `console_api`, `mcp_proxy`).
- Cleaned personal local tooling entries from `.gitignore`.
- Upgraded dependencies: `clap` `4.6.10`, `dirs` `5` → `7`, `sha2` `0.10` → `0.11` (explicit hex digest encoding), `anyhow` `1.0.105`, `libc` `0.2.191`, and `actions/checkout` `4` → `7`.
- Stabilized CI tests (`SO_SNDBUF`/`SO_RCVBUF` backpressure saturation, approval timeout headroom) and isolated `rust-cache` keys by runner OS.

### Removed
- Removed obsolete pre-Phase-0 draft `README - OPEN AGENT CONTROL PLANE - legirons draft.md`.
