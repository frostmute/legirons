# Threat Model

## Scope

This document describes the current unprivileged, local LegIrons supervisor on `master` (post-`v0.1.0`). Default mode is **not** a sandbox; opt-in `--isolate` on Linux adds a scoped `bubblewrap` namespace boundary (see [ISOLATE_DESIGN.md](ISOLATE_DESIGN.md)).

> A same-UID process cannot be perfectly contained by a same-UID userspace supervisor without relying on stronger OS isolation primitives.

This is a design constraint, not a defect that more PATH wrappers or PID traversal can remove.

**MCP deployment limits:** Embedded `Supervisor` users must configure a compatible `legiron` resolver executable for hostname-based upstreams. Without one, startup fails before child launch with `MCP server <name> requires a configured resolver executable`; numeric addresses do not require a helper. A nonempty but unusable helper path can fail at request time. The MCP transport and cancellation behavior have been tested on Linux, not macOS or BSD. Neither same-UID isolation nor redaction of encoded or transformed secrets is guaranteed.

## Actors and assumptions

Trusted:

- the host operating system and kernel;
- the LegIrons executable and supervisor;
- the operator who launches LegIrons; and
- the operator-controlled LegIrons installation.

The supervised root command and all descendants are untrusted. They run as the same UID as LegIrons, may execute arbitrary user-space commands, may intentionally evade wrappers, may modify inherited environment and `PATH`, may invoke absolute or equivalent binaries, and may deliberately leave the original process group/session.

The initial threat excludes root, kernel vulnerabilities, physical compromise, and compromise of the trusted OS, LegIrons binary, or operator. If the command acquires those capabilities, this model supplies no containment claim.

Unix mode bits and peer-UID checks separate other UIDs under ordinary OS permission checks. They do not separate the supervisor from a malicious process under the operator's UID. Same-UID inspection and mutation rights vary with `/proc`, `ptrace`, debugger, code-signing, and host hardening policy.

## Enforcement terminology and manifest

Every run records one structured enforcement manifest in `metadata.json`:

| Capability | Level | Mechanism | Exact scope |
| --- | --- | --- | --- |
| Audit | Observe | `local_jsonl` | Events emitted by LegIrons |
| Git | Cooperative | `managed_path_wrapper` | Git resolved through the supplied child `PATH` |
| Additional CLI tools (`cli_tools.<tool>`) | Cooperative | `managed_path_wrapper` | Built-in (`gh`, `npm`, `cargo`, `kubectl`, `terraform`) and custom `[cli.<tool>]` tools found on `PATH` |
| Process lifecycle | Enforced | `direct_child_launch_wait` | Root child |
| Process-group cleanup | Enforced | `unix_process_group_signaling` (default) / `bwrap_pid_namespace` (`--isolate`) | Members remaining in the original process group (default) or all processes in the sandbox PID namespace (`--isolate`) |
| MCP proxy (with policy) | Cooperative | `loopback_http_proxy` | Streamable HTTP traffic routed through `LEGIRON_MCP_URL` (bridged via `mcp.sock` under `--isolate`) and supervisor-spawned `stdio` MCP servers |
| Credential broker (with configured secrets) | Enforced | `supervisor_env_scrub_inject` | Configured environment variables marked for scrubbing, plus `env`/`file`/`command`/`keychain` loading and injection; no filesystem or same-UID isolation without `--isolate` |
| Linux isolation (opt-in `--isolate`) | Enforced | `bubblewrap_namespaces` | Unshared user/mount/PID/IPC/UTS/net namespaces with explicit project-only mount view and fail-closed preflight |

- **Observe** means LegIrons records a condition it sees; the record neither prevents the action nor claims complete system visibility.
- **Cooperative** means mediation applies only when execution uses the managed path. An intentionally evasive same-UID command can bypass it.
- **Enforced** means the trusted OS and LegIrons enforce behavior only inside the named scope. It never implies host-wide containment.

Use **observed**, **intercepted**, **blocked through the managed tool path**, and **terminated within the original process group**. Do not call the current design sandboxed, fully contained, tamper-proof, or impossible to bypass.

## Boundaries and guarantees

### Root lifecycle and original process group — Enforced, scoped

LegIrons launches the root child in a new process group with `setpgid` semantics, saves the positive group ID derived from that child, forwards SIGINT/SIGTERM to that exact group, and waits for the root child. Signal termination maps to conventional status 128+signal.

After root exit, LegIrons first closes console mutations and the wrapper authorization gate, then cancels every pending approval before probing only the saved original group with `kill(-pgid, 0)`. If members remain it records `supervisor.descendant_detected`, sends TERM, polls for a bounded interval, records `supervisor.cleanup`, and escalates to KILL with another bounded poll when necessary. Supervisor shutdown and operator Kill follow the same closure-before-cleanup rule. Approval Kill uses the supervisor-owned bounded termination path and resumes a stopped group before TERM. The control socket and wrappers are removed after process-group cleanup; `process.exit` is emitted last; the loopback HTTP listener then closes before `legiron run` returns. Internal error cleanup also uses bounded TERM/KILL behavior. Audit or cleanup-leg failure is accumulated and reported rather than short-circuiting remaining cleanup legs. LegIrons never accepts a PGID from the child and does not crawl descendant PIDs.

This guarantees signaling and cleanup attempts for members that remain in the original process group. A descendant that calls `setsid` or changes group escapes. An integer-PGID reuse race cannot be eliminated with POSIX process groups, although a group retains its identity while members remain. The deliberate escape regression proves and preserves this limitation.

### Managed CLI wrappers (`git` and `[cli.<tool>]`) — Cooperative

Private `wrappers/<tool>` symlinks (for `git`, built-in `gh`, `npm`, `cargo`, `kubectl`, `terraform`, and any custom `[cli.<tool>]` tool present on `PATH`) are prepended only to the child `PATH`, and `LEGIRON_WRAPPED_TOOLS` lists the wrapped tools. Each real executable is resolved and canonicalized first; a candidate with the same device/inode as `legiron` is rejected. An authenticated managed request is durably audited and deterministically classified before the wrapper can execute the pre-resolved absolute binary (passing the logical tool name as `argv[0]` for non-`git` tools so multicall binaries dispatch properly). Common global Git options (including `--no-advice`, `--no-lazy-fetch`, and `--attr-source`) are normalized before classification; unrecognized Git global options are denied (`git.unknown_global_option`), including with a custom policy. Stricter built-in Git defaults require approval for `push`, force-pushes, destructive local ops, and inline/shell aliases. Built-in profiles for `gh`, `npm`, `cargo`, `kubectl`, and `terraform` skip leading global flags, allow read-only commands, require approval for state-changing operations, and `allow_and_log` everything else. Sensitive actions produce an immutable approval request bound to the canonical executable, UTF-8 argv, cwd, rule, and unique `approval_...` identity.

Approval is one-shot and leaves `Pending` exactly once. Concurrent requests enter one FIFO queue, and the five-minute deadline starts when each request is created, so queue time counts. Terminal and web resolvers operate on that same request and state transition; the first valid resolution wins, records its `source`, and later or non-active attempts fail stale. The only operator decisions are approve once, deny, and kill run. An explicit Kill of the active request records `approval.killed`; requests invalidated for other reasons, including queued requests invalidated by Kill, record `approval.cancelled`. Kill terminally closes the queue: no queued prompt is activated, wrapper authorization and console mutations close, and the supervisor runs bounded process-group cleanup. Root-child exit and supervisor shutdown cancel every unresolved request after closing controls; wrapper disconnect cancels its request; timeout expires it; missing terminal denies it; terminal or audit failure cancels it and fails closed. No state can be reused for another invocation.

For an approved request, `approval.approved` is appended and synchronized before `tool.allow`; `tool.allow` is appended and synchronized before the final authorization response. That response repeats the immutable executable, argv, cwd, and approval ID, and the wrapper compares executable validity and exact argv/cwd before `exec`. Any missing, mismatched, malformed, disconnected, timed-out, cancelled, denied, or unaudited authorization prevents real Git execution.

This approval gate does not intercept absolute tool paths (outside `--isolate` overlays), changed `PATH`, unconfigured Git aliases, alternate binaries, or equivalent capabilities. The child can substitute the inherited wrapper socket/token environment and impersonate that endpoint because the current cooperative mode has no privilege boundary or cryptographic supervisor identity. The wrapper token and peer UID authenticate access to the genuine Unix endpoint; they do not prove a non-adversarial wrapper. The independent console token authorizes anyone who possesses the printed URL while the run is live. Human approval therefore does not change CLI wrappers from **Cooperative** to Enforced.

### Configured policy and MCP proxy — Cooperative

`legiron run --policy <file> <command>` loads `version = 1` or `version = 2` TOML and all named secrets before spawning the child. Without a policy, built-in CLI decisions apply and no MCP proxy is started. A policy may supply `[cli.git]`, custom `[cli.<tool>]` sections, named secrets, and named MCP servers (`transport = "http"` or `transport = "stdio"`). Exact rules take precedence in the order deny, require approval, allow-and-log, allow, followed by the configured default; unknown MCP servers are denied. Policy `version = 2` adds `arg_rules` using JSON pointers with one operator (`eq`, `in`, `glob`, `lt`, `gt`) that fail closed on type mismatches. Operations are normalized to lowercase, and custom `[cli.<tool>]` rules match the longest subcommand prefix first; MCP tool names are matched exactly.

With a policy the supervisor binds an ephemeral IPv4 loopback MCP proxy and supplies its base URL and a separate bearer token in `LEGIRON_MCP_URL` and `LEGIRON_MCP_TOKEN`. A client must explicitly route requests to `/mcp/<server-id>` and supply that token. For `transport = "stdio"` servers, the supervisor spawns the server in its own process group, strips `LEGIRON_*` variables, applies secret scrubbing, and injects only explicitly configured `env` and `secret_env` values. The proxy only handles a limited set of MCP methods, evaluates `tools/call`, and may annotate advertised descriptions with informational policy badges. Approval is one-shot and binds the server, tool, recursively key-sorted canonical JSON arguments, and their SHA-256 hash. Policy denial, unavailable audit, cancellation, or failed approval prevents forwarding through the proxy. Upstream HTTP requests use HTTPS except for literal IPv4 loopback HTTP, do not follow redirects or environment proxies, and inject configured bearer credentials.

This mediation cannot prevent direct network connections or credential use through another path in default mode (opt-in `--isolate` blocks direct network egress and bridges MCP over `mcp.sock`). The child holds the proxy token and other same-UID processes may inspect or steal it. Closing the authorization gate cancels pending approvals and registered upstream work. Hostname resolution runs in a helper process that is killed and reaped on cancellation; nonblocking connect polls for cancellation, and request writes are checked against the gate. These mechanisms do not retract bytes already delivered: an upstream action can complete after Kill. Shutdown is not a hard real-time guarantee under pathological OS scheduling, process-spawn, or kernel stalls.

### Secret handling and redaction — Scoped, not isolation

Secrets are loaded from configured environment variables (`source = "env"`), UTF-8 files (`source = "file"`), external helpers (`source = "command"`, argv-only, no shell, configurable `timeout_secs` default 10s, 16 KiB output cap), or OS keychain (`source = "keychain"`, invoking `secret-tool` on Linux or `security` on macOS via argv-only helper execution). File, command, and keychain loading strip one trailing LF and optional preceding CR. Empty values, values containing non-ASCII-graphic characters, helper errors, and helper timeouts fail startup without echoing helper stdout, stderr, or arguments. Environment variables marked `scrub_from_child` (the default) are removed from the child environment; setting it false retains them, and scrubbing `PATH` is rejected. The supervisor retains zeroizing secret values and injects configured upstream bearer credentials or `stdio` `secret_env` entries. File secrets are not removed from disk or made inaccessible to the child in default mode. Scrubbing cannot protect other copies, same-UID process memory, or credentials obtained by other means.

When a policy is present, literal loaded secret values of at least eight bytes are redacted in metadata, audit event string values, approval displays, and opt-in desktop notifications (which also strip URL fragments). Redaction is not a secrecy boundary: short, partial, encoded, transformed, and unknown values can appear; event JSON keys are not redacted, and child output and upstream responses are not generally redacted. Restrict access to the run state, terminal, and client, and avoid passing secrets in arguments or tool payloads.

### Opt-in Linux namespace isolation (`--isolate`) — Enforced, scoped

When `--isolate` is requested on Linux, LegIrons preflights `bubblewrap` (`bwrap`) and unprivileged user namespaces and fails closed rather than falling back to cooperative execution. It launches the child inside unshared user, mount, PID, IPC, UTS, and network namespaces with `--die-with-parent`, mounts only system trees, fresh `/dev`/`/proc`/`/tmp`/empty `$HOME`, and read-write `<cwd>`, binds `control.sock` (and `mcp.sock` when proxying MCP) under `/run/legiron/`, and overlays `/usr/bin/git` plus dedicated non-symlink `/usr/bin/<tool>` binaries (skipping symlinks and shared multicall binaries) with the `legiron` binary so direct path calls fail closed. Host `$HOME`, `~/.ssh`, runs directories, and file secrets are not mounted, direct network egress is blocked, and `setsid` descendants inside the sandbox PID namespace are terminated when the sandbox exits. See [ISOLATE_DESIGN.md](ISOLATE_DESIGN.md).

### Control endpoint and peer UID — Defense in depth

The child receives `LEGIRON_CONTROL_SOCKET` and `LEGIRON_RUN_TOKEN` for wrapper access, plus `LEGIRON_MCP_URL` and `LEGIRON_MCP_TOKEN` when a policy is supplied. UUID v4 supplies a fresh 122-bit random wrapper capability. It is absent from argv, metadata, events, and diagnostics. Both capabilities are visible to the supervised environment by design and may be readable by other same-UID processes under platform policy.

All requests remain token-authenticated. Before reading request bytes, Linux additionally validates `SO_PEERCRED`; macOS, FreeBSD, OpenBSD, NetBSD, and DragonFly validate `getpeereid`. Lookup failure or UID mismatch rejects the connection. Other Unix targets use a documented token-only fallback. A same-UID match is not wrapper provenance.

### Operator console — Authenticated loopback control, not an isolation boundary

Each run binds one ephemeral HTTP listener exactly to numeric `127.0.0.1` and prints `http://127.0.0.1:<port>/#token=<console-token>`. The UUID v4 console token is separate from the wrapper token. The browser fragment is not transmitted in an HTTP request: embedded `app.js` reads it, immediately removes it with `history.replaceState`, retains it only in closure memory, and uses `Authorization: Bearer ...` with JSON APIs. The server compares the bearer value without content-dependent early exit. Static assets require the exact Host but no bearer; all API routes require it. Mutations additionally require the exact same-origin `Origin`, exact JSON `{}` body, and an open mutation gate.

These checks defend against remote peers, ordinary cross-origin browser requests, accidental referrer disclosure, stale controls, and ambient unauthenticated access under their stated assumptions. The server also emits no-store, restrictive CSP, no-sniff, no-referrer, frame-denial, same-origin opener/resource, and restricted permissions headers. They do not defend against a malicious same-UID process that reads terminal output, browser/process memory, or the token, nor against an operator-created proxy that exposes loopback. HTTP is unencrypted because it is loopback-only; there is no remote-access or multi-user claim.

The HTTP interface exposes one `RunState` snapshot maintained in memory: run identity, command, PID, cwd, start time, status, the exact enforcement manifest, at most one active approval, and at most 200 recent activity rows. It never polls or reparses `metadata.json` or `events.jsonl`; JSONL remains the authoritative durable forensic record. The embedded UI further renders at most 100 activity rows. Replacing run-state pathnames can affect discoverability and forensic files under the same-UID model, but does not rewrite the live snapshot.

Accepted mutations return 202. A stale, non-active, already resolved, or expired approval returns 409. Once root exit, signal, shutdown, or Kill closes console mutations, further mutations return 410 while the listener remains available during cleanup; after final event recording the listener is torn down. Response bodies are informational and do not create authority.

### Run-state filesystem — Enforced against other UIDs, limited against same UID

The random run leaf and wrapper directory are created with mode `0700`; metadata, event log, run lock, and control socket are `0600`. Metadata, events, and `run.lock` use exclusive creation, final-component no-follow, close-on-exec, and exact descriptor modes. Existing files or symlinks are never overwritten.

The event writer opens `events.jsonl` once with `O_APPEND` and retains that descriptor in a shared `Arc` across clones. One file mutex serializes complete records and remains held through `write_all` and `sync_data`. Creation of the event entry is followed by a directory sync. Rename, unlink, or pathname replacement cannot redirect later writes to a replacement file. A write or sync failure permanently poisons the shared writer so later event writes and managed authorizations fail closed. Failure of any audit event required before authorization yields no executable authorization. If recording Kill or terminal-failure cancellation itself fails, the approval queue remains closed, the stopped group is not resumed, and supervisor-owned bounded cleanup still runs; errors from cleanup audit records do not prevent the remaining cleanup legs.

Successful `sync_data` calls provide the durable causal boundary required before authorization is returned. They do **not** make audit state immutable, complete against evasion, or always discoverable. After rename, the original inode may only be found under its new name. After unlink, writes continue to the open inode but become unreachable and disappear when the final descriptor closes. A same-UID process can still truncate or modify the inode through another descriptor, alter prior records, rename run paths, or remove audit state.

Socket shutdown records the bound entry's device/inode and unlinks only a matching socket. This final check and unlink are not an atomic same-UID primitive. Wrapper cleanup removes only the expected `wrappers/git` entry and then an empty directory; unexpected contents are not recursively deleted. `legiron runs prune` follows the same non-recursive rule: it skips symlinks, non-UUID directories, live runs (`run.lock` held, `control.sock`, or `wrappers/`), and any directory containing unexpected entries.

## Assets not isolated

Host files, credentials, processes, network access, syscalls, and resources available to the UID remain available to the supervised command. LegIrons provides no namespace, mount, network, syscall, MAC, cgroup, container, VM, credential, or root boundary.

LegIrons does not guarantee:

- containment of a malicious same-UID command;
- interception of Git outside the managed Git path;
- interception of MCP traffic bypassing the proxy, complete secret redaction, rollback of already-delivered upstream operations, or a hard shutdown deadline under pathological kernel or process-spawn stalls;
- prevention or cleanup of deliberate process-group/session escape;
- complete process-tree containment;
- an unforgeable same-UID control endpoint;
- tamper-proof, complete, or always-discoverable audit history;
- confidentiality/integrity of host assets already available to the UID;
- protection against root, kernel compromise, injected code, or permitted same-UID process inspection;
- transparent non-UTF-8 Git argv, which fails closed;
- secrecy of the printed console token from other processes or people able to observe the operator terminal or browser;
- remote console access, TLS, accounts, sessions, multi-operator identity, persistent history, or cross-run authority; or
- browser-origin protection after an operator disables browser safeguards, modifies embedded assets, or deliberately proxies the loopback listener.

## Approval terminal and platform differences

The approval coordinator opens `/dev/tty` independently with `O_CLOEXEC`; it never races a handler thread against inherited stdin. At startup, a usable terminal must be controlled by the supervisor process group. Before prompting, LegIrons stops the original child group, transfers terminal foreground ownership to the supervisor with `tcsetpgrp` while blocking `SIGTTOU` in that thread, briefly resumes the child in the background so a queued child read receives `SIGTTIN`, and stops the group again. It then invokes `tcflush(..., TCIFLUSH)` before writing the prompt. Terminal approval displays redact secrets before escaping control and bidirectional formatting characters in request fields. This discards all terminal input queued before the prompt, so a prewritten `a\n` cannot authorize or start Git. A decision must be a fresh post-prompt, Enter-terminated line of at most 64 bytes whose ASCII-whitespace-trimmed content is exactly one case-insensitive letter: `a`, `d`, or `k`; longer lines and embedded text are ignored. Approve, deny, and expiry restore the child foreground group and send `SIGCONT`. Kill retains supervisor ownership, terminally cancels the rest of the FIFO queue, and enters the shared bounded termination path. Drop/error paths restore safe ownership or terminate rather than authorize ambiguously.

Absence of `/dev/tty`, a non-terminal descriptor, an unexpected initial foreground owner, or failed terminal transfer/read/restore never implies consent. When a live web resolver is registered, lack of a usable terminal does not resolve the request: it remains pending for a web decision until its deadline or cancellation. When no usable resolver is available, the fail-closed sequence is `approval.required`, `approval.denied`, `tool.deny` with a clear no-terminal reason, and run termination is requested.

The implementation requires Unix process groups, signals, Unix sockets, executable modes, symlinks, device/inode identity, terminal job-control primitives, and an available numeric IPv4 loopback interface. Linux uses `SO_PEERCRED` and can recognize zombies through `/proc` in regression tests. macOS and listed BSDs use `getpeereid`; they do not share Linux `/proc` assumptions, but use the same `/dev/tty` and POSIX foreground-process-group design. Unsupported Unix platforms retain token-only wrapper authentication. Socket pathname limits, socket permission enforcement, terminal/job-control details, browser availability, same-UID process inspection, and future sandbox facilities differ by OS.

See [ISOLATE_DESIGN.md](ISOLATE_DESIGN.md) for the implemented opt-in Linux `bubblewrap` isolation boundary and [ISOLATION_OPTIONS.md](ISOLATION_OPTIONS.md) for remaining options such as Landlock, seccomp, and post-v1.0 macOS backends.
