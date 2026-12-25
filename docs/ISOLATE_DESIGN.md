# Hardened Linux Isolation Design (`--isolate`)

Status: design + fail-closed `bwrap` launcher implemented; live namespace integration tests require a Linux host with `bubblewrap` and unprivileged user namespaces enabled.

## Goal

Turn LegIrons from a cooperative same-UID guardrail into an opt-in, namespace-enforced boundary on Linux using `bubblewrap` (`bwrap`). When `--isolate` is requested, LegIrons **must fail closed** if `bwrap` or user namespaces are unavailable and must **never** silently fall back to cooperative execution.

## Namespace boundaries

When `--isolate` is active, LegIrons spawns the root child inside:

- `--unshare-user` (mapped to the invoking UID/GID)
- `--unshare-mount` (explicit minimal mount table; no host `$HOME`, no `~/.ssh`, no runs directory, no secret files)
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
| `<wrapper_dir>` | read-only bind | per-run `wrappers/` | managed `git` wrapper |
| `/run/legiron/control.sock` | bind | per-run `control.sock` | authenticated Unix control socket |

Explicitly **not** mounted:

- host `$HOME` (blocks `~/.ssh`, `~/.gnupg`, `~/.aws`, browser profiles, agent tokens)
- `$XDG_STATE_HOME/legiron/runs` (blocks access to audit logs, metadata, and other runs)
- any path listed under `[secrets.*]` with `source = "file"`

## Network & MCP proxy bridge

Inside `--unshare-net`, the child has no route to the host network or the host loopback `127.0.0.1` MCP listener.

- **Control socket:** bind-mounted directly at `/run/legiron/control.sock` (`LEGIRON_CONTROL_SOCKET=/run/legiron/control.sock`).
- **MCP proxy (follow-up bridge required for full network-isolated MCP):** an optional supervisor-side Unix-socket-to-loopback bridge mounted at `/run/legiron/mcp.sock`, with a tiny in-sandbox loopback forwarder or Unix-socket MCP client configuration. Until that bridge lands, `--isolate` keeps `--unshare-net` strictly enabled and rejects direct egress (fail-closed).

## Process containment

With `--unshare-pid --die-with-parent`, the child runs under `bwrap`'s tiny PID-1 init inside the PID namespace. Even if a descendant calls `setsid()` to escape the Unix process group, terminating `bwrap` causes the kernel to kill every process remaining in the sandbox PID namespace.

## Git bypass prevention

To block `/usr/bin/git` bypasses inside `--isolate`, a future step can mount an explicit read-only overlay over `/usr/bin/git` (pointing to the wrapper) while providing the real Git binary only via a non-standard path reachable through a restricted capability — or keep `git` blocked unless invoked via the wrapper socket. This design leaves the mount table minimal and auditable so that bypass test cases remain explicit.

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
