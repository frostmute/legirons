# Changelog

All notable changes to LegIrons are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
