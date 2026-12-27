# Hardened Linux Isolation Design (`--isolate`)

Status: implemented and verified with live `bubblewrap` regression tests on Linux (`tests/isolate.rs`).

## Goal

Turn LegIrons from a cooperative same-UID guardrail into an opt-in, namespace-enforced boundary on Linux using `bubblewrap` (`bwrap`). When `--isolate` is requested, LegIrons **must fail closed** if `bwrap` or user namespaces are unavailable and must **never** silently fall back to cooperative execution.

## Namespace boundaries

When `--isolate` is active, LegIrons spawns the root child inside:

- `--unshare-user` (mapped to the invoking UID/GID)
- private mount namespace (unshared automatically by `bwrap`; no host `$HOME`, no `~/.ssh`, no runs directory, no secret files)
- `--unshare-pid` (prevents `setsid` / process-group escapes from outliving the sandbox)
- `--unshare-ipc`
- `--unshare-uts`
- `--unshare-net` (no host interfaces or direct outbound network egress)
- `--die-with-parent` (kernel tears down the sandbox if the supervisor exits unexpectedly)

## Filesystem view

| Path in sandbox | Mount | Source | Purpose |
| --- | --- | --- | --- |
| `/usr`, `/bin`, `/lib`, `/lib64` | read-only bind | host | toolchains and dynamic linker (only paths that exist on the host) |
| `/etc/ld.so.cache`, `/etc/ssl`, `/etc/alternatives`, `/etc/gitconfig` | read-only bind (if present) | host | linker cache, CA roots, system config |
| `/dev` | `--dev /dev` | fresh | minimal device tree |
| `/proc` | `--proc /proc` | fresh | scoped to the sandbox PID namespace |
| `/tmp` | `--tmpfs /tmp` | fresh | private writable temp directory |
| `/home/agent` | `--tmpfs /home/agent` | fresh | private empty `$HOME` (no host `~/.ssh`, `~/.config`, or credentials) |
| `<cwd>` | read-write bind | host `<cwd>` | supervised project workspace only |
| `<wrapper_dir>` | read-only bind | per-run `wrappers/` | managed CLI wrappers (`git`, `gh`, `npm`, `cargo`, `kubectl`, `terraform`, custom `[cli.<tool>]`) |
| `/run/legiron/control.sock` | bind | per-run `control.sock` | authenticated Unix control socket |

Explicitly **not** mounted:

- host `$HOME` (blocks `~/.ssh`, `~/.gnupg`, `~/.aws`, browser profiles, agent tokens)
- `$XDG_STATE_HOME/legiron/runs` (blocks access to audit logs, metadata, and other runs)
- any path listed under `[secrets.*]` with `source = "file"`

## Network & MCP proxy bridge

Inside `--unshare-net`, the child has no route to the host network or the host loopback `127.0.0.1` MCP listener.

- **Control socket:** bind-mounted directly at `/run/legiron/control.sock` (`LEGIRON_CONTROL_SOCKET=/run/legiron/control.sock`).
- **MCP proxy bridge:** when an MCP proxy is active under `--isolate`, the supervisor binds a `0600` Unix socket (`mcp.sock`) bridged to the host loopback `McpProxyServer` and bind-mounts it at `/run/legiron/mcp.sock`. Inside `--unshare-net`, `legiron --legiron-internal-mcp-bridge /run/legiron/mcp.sock -- <command>` binds an isolated `127.0.0.1:0` listener, forwards connections over the Unix socket to the host proxy, and exports `LEGIRON_MCP_URL` for the child. Direct egress to external networks or other host loopback ports remains blocked by the network namespace.

## Process containment

With `--unshare-pid --die-with-parent`, the child runs under `bwrap`'s tiny PID-1 init inside the PID namespace. Even if a descendant calls `setsid()` to escape the Unix process group, terminating `bwrap` causes the kernel to kill every process remaining in the sandbox PID namespace.

## CLI wrapper bypass prevention

Under `--isolate`, the host `legiron` binary is bind-mounted read-only at `/run/legiron/legiron` and overlaid read-only onto `/usr/bin/git` (and the resolved `real_git` path if distinct). For additional wrapped tools, LegIrons also overlays dedicated non-symlink `/usr/bin/<tool>` binaries (and matching-basename canonical binaries under `/usr/`, `/bin/`, `/lib/`, or `/lib64/`), while skipping symlinks (rejected by `bwrap`) and shared multicall binaries. `LEGIRON_WRAPPED_TOOLS` is exported inside the sandbox so multicall dispatch recognizes custom tools. Invoking an overlaid path (with or without `LEGIRON_CONTROL_SOCKET` / `LEGIRON_RUN_TOKEN`) enters the `legiron` wrapper and fails closed instead of executing the real binary directly. Host-side RPC execution for allowed commands inside `--isolate` is future work.

## Preflight & fail-closed contract

Before launching the child under `--isolate`:

1. Confirm `cfg!(target_os = "linux")`.
2. Locate `bwrap` via `PATH` (must be an executable regular file).
3. Probe unprivileged namespace creation with `bwrap --ro-bind / / --unshare-all -- /bin/true` (or equivalent minimal probe).
4. On any failure, abort startup with a clear error message and do **not** run the child command unsandboxed.

## Enforcement manifest updates (when `--isolate` is active)

- `process_group_cleanup`: level `enforced`, mechanism `bwrap_pid_namespace`, scope `all processes inside sandbox PID namespace (including setsid descendants)`
- `isolation`: level `enforced`, mechanism `bubblewrap_namespaces`, scope `unshared user/mount/pid/ipc/uts/net namespaces with explicit mount view`

## Required regression tests (on a `bwrap`-enabled Linux host)

1. Direct outbound network egress fails inside `--isolate`.
2. Host `~/.ssh`, runs dir, and secret files are inaccessible inside `--isolate`.
3. A `setsid` escape fixture is terminated when the sandbox exits.
4. Absolute `/usr/bin/git push` without proxy mediation fails under the hardened Git view.
5. Missing `bwrap` or disabled user namespaces fails closed without running the command.
