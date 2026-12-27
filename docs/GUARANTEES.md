# Guarantees and Enforcement Specification

This document specifies exactly what LegIrons guarantees today, what it does **not** guarantee, its enforcement provenance manifest, run-state lifecycle, and shutdown ordering.

## Default Git and CLI policy

Without a policy file, managed Git policy allows `status`, `diff`, `log`, `show`, `branch`, and `rev-parse`; allows and logs local operations such as `add`, `commit`, `checkout`, `switch`, and `restore`; and allows and logs unknown subcommands. Stricter built-in defaults require one human approval for `push`, force-pushes (`push.force`), destructive local operations (`reset.hard`, `clean.force`, `branch.delete_force`, `stash.drop`, `stash.clear`, `reflog.expire`, `gc.prune_now`, `filter-branch`, `filter-repo`, `checkout.discard`, `restore.discard`), and inline `-c alias.*` / shell alias expansions (`alias.shell`) when they reach the wrapper:

```text
LEGIRON APPROVAL
  git push origin main
  cwd:  /home/user/project
  rule: git.push
  [a] approve once  [d] deny  [k] kill run
```

The CLI decision is valid for that exact executable, UTF-8 argv, and cwd once only. A decision must be entered **after the prompt appears** as a fresh, Enter-terminated line whose ASCII-whitespace-trimmed content is exactly one letter: `a`, `d`, or `k` (case-insensitive); lines longer than 64 bytes are discarded as decisions. `a` permits that invocation, `d` denies it, and `k` denies it and terminates the supervised run through the existing bounded process-group cleanup. Text containing a decision letter is not a decision. The request expires after five minutes, including time waiting behind earlier requests. Common global Git options (including `--no-advice`, `--no-lazy-fetch`, and `--attr-source`) are normalized before classification. Unrecognized Git global options are denied through the managed wrapper (`git.unknown_global_option`), including with a custom policy; configured repo aliases remain unknown operations unless expanded inline via `-c alias.*`.

LegIrons also ships conservative built-in profiles for `gh`, `npm`, `cargo`, `kubectl`, and `terraform` and accepts custom `[cli.<tool>]` TOML sections (for any valid tool name matching `[A-Za-z0-9._-]+`, up to 64 bytes, excluding `.`, `..`, and case-insensitive `git`, which uses `[cli.git]`). Subcommand matching skips leading tool-specific global flags and extracts up to three positional tokens; custom tool rules match the longest subcommand prefix first, with tier precedence `deny`, `require_approval`, `allow_and_log`, `allow`, then `default_decision`. Built-in profiles allow common read-only queries, require approval for state-changing commands (such as `gh pr merge`, `npm publish`, `cargo publish`, `kubectl delete|apply`, and `terraform apply|destroy`), and `allow_and_log` everything else. Cooperative interception limitations still apply to every wrapped CLI. There are no remembered decisions, policy-editing controls, daemon, or persistent service.

## Enforcement provenance

Every `metadata.json` contains a structured manifest so events cannot be presented as stronger than their boundary:

| Capability | Level | Mechanism | Exact scope |
| --- | --- | --- | --- |
| Audit | `observe` | `local_jsonl` | Events emitted by LegIrons |
| Git | `cooperative` | `managed_path_wrapper` | Git resolved through the supplied child `PATH` |
| Additional CLI tools (`cli_tools.<tool>`) | `cooperative` | `managed_path_wrapper` | Built-in (`gh`, `npm`, `cargo`, `kubectl`, `terraform`) and custom `[cli.<tool>]` tools found on `PATH` |
| Process lifecycle | `enforced` | `direct_child_launch_wait` | Root child |
| Process-group cleanup | `enforced` | `unix_process_group_signaling` (default) / `bwrap_pid_namespace` (`--isolate`) | Members remaining in the original process group (default) or all processes inside the sandbox PID namespace (`--isolate`) |
| MCP proxy (with policy) | `cooperative` | `loopback_http_proxy` | Streamable HTTP traffic routed through `LEGIRON_MCP_URL` (bridged via `mcp.sock` under `--isolate`) and supervisor-spawned `stdio` MCP servers |
| Credential broker (with configured secrets) | `enforced` | `supervisor_env_scrub_inject` | Configured environment variables marked for scrubbing, plus `env`/`file`/`command`/`keychain` loading and injection into upstream bearer headers or `stdio` `secret_env`; no filesystem or same-UID isolation without `--isolate` |
| Linux isolation (opt-in `--isolate`) | `enforced` | `bubblewrap_namespaces` | Unshared user/mount/PID/IPC/UTS/net namespaces with explicit project-only mount view and fail-closed preflight |

Tool events remain factual `tool.request`, `approval.required`, `approval.activated`, `approval.approved`, `approval.denied`, `approval.killed`, `approval.expired`, `approval.cancelled`, `tool.allow`, `tool.deny`, and `run.kill_requested` records. `approval.killed` means an operator explicitly chose Kill and includes `source: "terminal"` or `"web"`; `approval.cancelled` represents other invalidation, including queued requests cancelled by a run Kill. "Blocked" means blocked through the managed wrapper, not impossible to perform another way.

For an authorized MCP tool call, `tool.allow` carries a generated `request_id` shared with a subsequent `mcp.completed` event. Its `elapsed_ms` measures from authorization to the end of response forwarding. `success` means the HTTP response was forwarded successfully, `upstream_error` means the upstream request or response failed, and `interrupted` covers other incomplete forwarding, including cancellation and client disconnect. A successful HTTP response can still contain an MCP-level error. If the audit writer fails, the completion cannot be recorded and an error is reported on standard error.

## What LegIrons Guarantees Today

Within the scopes above, LegIrons:

- launches the root child in a new Unix process group using `setpgid` semantics and waits for that child;
- forwards SIGINT as SIGINT and SIGTERM as SIGTERM, preserving conventional statuses 130 and 143;
- after root exit, first closes the authorization gate, then cancels pending approvals, checks the exact original process group, terminates remaining members with bounded TERM/KILL escalation, and keeps run-state cleanup ordered;
- records `supervisor.descendant_detected` and `supervisor.cleanup` only when original-group descendants remain; `process.exit` is always the final event;
- evaluates managed CLI wrapper requests (`git` and enabled `[cli.<tool>]` tools) before execution and fails closed when wrapper IPC, authentication, peer validation, policy audit, terminal ownership, approval timeout, cancellation, or response handling fails. An audit failure before authorization denies the action; an audit failure while recording Kill or terminal-failure cancellation cannot resume the stopped group or skip supervisor cleanup.
- serializes concurrent approvals FIFO; every request has a unique `approval_...` identity and can leave `Pending` exactly once;
- binds a CLI approval to one immutable canonical executable, argv, and cwd, echoes that binding in the authorization response, and has the wrapper compare it with its captured action before `exec`; MCP approvals bind the server, tool, and canonical arguments (with optional `version = 2` JSON-pointer `arg_rules`);
- loads secrets from `env`, `file`, `command` (argv-only, no shell, configurable `timeout_secs` default 10s, 16 KiB output cap, single trailing LF/CRLF strip), or `keychain` (`secret-tool` on Linux, `security` on macOS) before spawning the child and fails closed on helper errors or timeouts without echoing helper output, stderr, or arguments;
- appends and `sync_data`s each complete event while holding one shared writer lock; for an approved action, `approval.approved` is durable before `tool.allow`, and `tool.allow` is durable before authorization returns to the wrapper;
- invokes only the canonical absolute executable resolved before child `PATH` mutation after an intercepted allow (passing the logical tool name as `argv[0]` for non-`git` wrappers so multicall real binaries dispatch properly);
- creates the random run leaf and wrapper directory at `0700`, and creates metadata, events, run lock, and the control socket at `0600`;
- creates `metadata.json` and `events.jsonl` exclusively without following the final symlink;
- retains one shared `O_APPEND` event descriptor across all writer clones, so renaming, unlinking, or replacing `events.jsonl` cannot redirect later writes;
- gives the child `LEGIRON_CONTROL_SOCKET`, `LEGIRON_RUN_TOKEN`, and `LEGIRON_WRAPPED_TOOLS` for wrapper access, and, when a policy is supplied, `LEGIRON_MCP_URL` and `LEGIRON_MCP_TOKEN` for proxy access;
- when opt-in `--isolate` is requested on Linux, fails closed if `bwrap` or unprivileged user namespaces are unavailable, isolates the child in user/mount/PID/IPC/UTS/network namespaces, exposes only `<cwd>`, overlays `/usr/bin/git` and dedicated non-symlink `/usr/bin/<tool>` binaries, and bridges MCP over `mcp.sock`;
- maintains one bounded `RunState` snapshot in memory for the console while retaining JSONL as the forensic record;
- binds the per-run HTTP server exactly to `127.0.0.1` on an ephemeral port, authenticates APIs with a separate random fragment token, and closes mutations before authorization/process cleanup;
- resolves terminal and web decisions through one first-winner state transition and records the winning source; and
- serves fixed embedded assets with restrictive browser-origin and content-security headers, then closes the listener before `legiron run` returns.

The event descriptor and per-record `sync_data` guarantees are scoped. A successful sync establishes the required authorization ordering, but does not make the audit tamper-proof or always discoverable: after rename, records follow the original inode; after unlink, writes continue to the open inode but become unreachable and disappear when the final descriptor closes. Same-UID truncation or modification through another descriptor is not prevented. Any append or sync failure permanently poisons the writer and all subsequent managed actions fail closed.

## What LegIrons Does NOT Guarantee Yet

LegIrons does not guarantee:

- containment of a malicious same-UID process;
- in default mode (without `--isolate`): interception of absolute tool paths, a child-modified `PATH`, unconfigured repo aliases, alternate binaries, or unrelated tools;
- an unforgeable endpoint against a same-UID child that can substitute inherited socket/token environment;
- in default mode (without `--isolate`): prevention of deliberate `setsid`/process-group escape or cleanup of processes that leave the original process group;
- tamper-proof or always-discoverable audit state against the same UID;
- protection from same-UID environment inspection, `ptrace`, debugger access, or run-state mutation where the OS permits it;
- filesystem, network, syscall, namespace, resource, or credential isolation in default mode (use opt-in `--isolate` on Linux for namespace isolation; Landlock/seccomp remain future work);
- protection against root, a kernel exploit, or a compromised host;
- transparent forwarding of non-UTF-8 wrapped CLI argv, which fails closed;
- in default mode (without `--isolate`): interception of MCP clients that bypass the loopback proxy or protection of credentials accessible through other paths;
- complete secret redaction, rollback of an upstream action already delivered before Kill, or a hard shutdown deadline under pathological kernel or process-spawn stalls;
- terminal approval when no usable controlling terminal exists or terminal ownership cannot be transferred safely; a registered live web resolver may instead keep the request pending and resolve it, while the request fails closed when no resolver is available or after the five-minute deadline;
- persistent, session-wide, or reusable approval authority;
- remote console access, TLS, multiple operators, user accounts, sessions, persistent history, or cross-run control;
- secrecy from malicious same-UID processes that can inspect the operator's terminal, browser, or process memory, or steal the printed console URL; or
- browser security if the operator loads modified assets, disables browser protections, or exposes the loopback port through another proxy.

A same-UID process cannot be perfectly contained by a same-UID userspace supervisor without stronger OS isolation primitives. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Run state and shutdown

Each run creates `$XDG_STATE_HOME/legiron/runs/<random-run-id>/` (fallback `~/.local/state/legiron/runs/<random-run-id>/`):

- `metadata.json` (`0600`): exclusively created run metadata and enforcement provenance; it is never overwritten by LegIrons, but remains mutable by the same UID;
- `events.jsonl` (`0600`): append records written through one retained descriptor;
- `control.sock` (`0600`): authenticated per-run Unix socket, removed only if its device/inode still matches the socket LegIrons bound;
- `mcp.sock` (`0600`, only with `--isolate` and an active MCP proxy): Unix-socket bridge to the host loopback MCP proxy;
- `run.lock` (`0600`): advisory `flock` lock held for the lifetime of the run so `legiron runs prune` never removes a live run, removed on shutdown; and
- `wrappers/<tool>` inside `wrappers/` (`0700`): temporary symlinks to canonical `legiron` for `git` and every enabled wrapped CLI tool present on `PATH`.

When the run directory path exceeds the Unix socket address limit, the control socket instead lives in a private `0700` per-run directory under `/tmp`. LegIrons removes that directory after closing and removing its socket.

Root-child exit first closes console mutations and the wrapper authorization gate, then cancels pending approvals before original-group cleanup. Supervisor shutdown and signals do the same; a wrapper disconnect cancels its own request. Choosing Kill closes the approval queue: the active request becomes `approval.killed`, every queued request is cancelled without receiving a prompt, authorization and console mutation gates close, and the supervisor uses the shared bounded process-group termination path. Shutdown (`Supervisor::shutdown_run` in `src/supervisor.rs`) invalidates the wrapper token before joining IPC handlers, verifies/removes only the original socket entry, shuts down the MCP proxy (and `mcp.sock` bridge if active), removes only the expected `wrappers/<tool>` entries, and then removes the wrapper directory only if empty. Unexpected attacker-added wrapper contents are left in place and reported rather than recursively deleted. Cleanup attempts every independent leg even when an audit, socket, wrapper, process, or console leg fails. After final `process.exit`, the loopback listener is closed and `run.lock` is released before `legiron run` returns.

## Approval terminal and platform behavior

The supervisor opens `/dev/tty` directly with a close-on-exec descriptor; approval threads never compete for inherited stdin. When an approval reaches the front of the FIFO queue, LegIrons stops the original child process group, transfers terminal foreground ownership to the supervisor with `tcsetpgrp` while blocking `SIGTTOU` in that thread, briefly resumes the child in the background so a queued child read is stopped by `SIGTTIN`, and stops the group again. It then calls `tcflush(..., TCIFLUSH)` **before rendering the prompt**, discarding terminal input queued before that prompt. Terminal approval displays redact secrets before escaping control and bidirectional formatting characters in request fields. Consequently a prewritten `a\n` cannot authorize or execute the action: only a fresh post-prompt, Enter-terminated line of at most 64 bytes whose trimmed content is one case-insensitive `a`, `d`, or `k` is a decision. It then restores the child foreground group and sends `SIGCONT` for approve, deny, and expiry. Kill keeps terminal ownership with the supervisor and reuses the bounded TERM/KILL path. Queue time counts toward the five-minute deadline.

Absence of `/dev/tty` or a usable controlling terminal never implies consent. When a live web resolver is registered, the request remains pending for a web decision until its deadline or cancellation. Only when no usable resolver is available does the fail-closed sequence become `approval.required`, `approval.denied`, and `tool.deny`, with the reason `approval required but no operator terminal is available`. If a terminal path is available but terminal I/O or ownership transfer/read/restore fails, the request is cancelled and run termination is requested. Root exit, supervisor shutdown, and wrapper disconnect likewise cancel unresolved approvals exactly once.

- Linux validates the connecting UID with `SO_PEERCRED`.
- macOS, FreeBSD, OpenBSD, NetBSD, and DragonFly validate it with `getpeereid`.
- Other Unix targets use the token-only fallback and must not be treated as equivalent peer provenance.

Credential lookup failure or UID mismatch rejects a connection before request bytes are read or tool events are recorded. A matching UID is defense in depth, not wrapper identity: the supervised command intentionally has the same UID and token.

Approval terminal ownership requires Unix process groups, `/dev/tty`, `tcgetpgrp`/`tcsetpgrp`, and Unix signals. Linux and macOS/BSD share that mechanism and the POSIX negative-PGID cleanup design. Linux regression tests can additionally recognize `/proc` zombie state; other systems must use bounded process-existence observation. Unix socket pathname limits, mode enforcement details, terminal/job-control behavior, and same-UID inspection controls vary by platform.

## Deliberate escape limitation

A regression fixture calls `libc::setsid` and proves that the escaped helper survives cleanup of the original process group. The fixture is guarded and self-expires; it exists to prevent future claims of complete process-tree containment. LegIrons deliberately does not crawl descendant PIDs to solve this limitation.

## Source layout

```text
src/
├── main.rs        multicall legiron/<tool> entry point, setup, policy, and runs CLI
├── cli.rs         CLI parsing and XDG state run-leaf creation
├── runs.rs        run-directory retention, locking, list/show/tail, and `runs prune`
├── supervisor.rs  phased root lifecycle, console lifecycle, and original-group cleanup
├── isolate.rs     opt-in Linux bubblewrap preflight, mount view, overlays, and MCP bridge
├── approval.rs    shared FIFO one-shot terminal/web approval state machine
├── notify.rs      opt-in desktop notifications (`--notify`) and terminal bell (`--bell`)
├── control.rs     shared authorization gate and one-shot run Kill control
├── run_state.rs   bounded in-memory live state and activity projection
├── console.rs     ephemeral loopback HTTP server and embedded asset routing
├── console/       CSP-compatible HTML, CSS, and JavaScript operator UI
├── events.rs      enforcement manifest, live recorder, and retained-fd audit writer
├── mcp.rs         cooperative loopback MCP HTTP/stdio proxy
├── mcp/           cancellable resolver helper, nonblocking transport, and stdio runner
├── secrets.rs     env/file/command/keychain secret loading, scrubbing, and redaction
├── ipc.rs         bounded authenticated Unix IPC and peer UID validation
├── policy.rs      deterministic managed CLI (git, built-ins, custom) and MCP policy
├── wrappers.rs    executable discovery, multicall detection, and targeted cleanup
└── lib.rs         library exports for integration tests
```

## Verification

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --test git_wrapper
cargo test --locked --test cli_wrappers
cargo test --locked --test policy_cli
cargo test --locked --test audit_log
cargo test --locked --test approval
cargo test --locked --test approval_control
cargo test --locked --test console_api
cargo test --locked --test mcp_proxy
cargo test --locked --test mcp_stdio
cargo test --locked --test isolate
cargo test --locked --test process_group_regression -- --test-threads=1
cargo test --locked --all-targets -- --test-threads=1
cargo build --locked --release
```

Linux CI also runs `tests/mcp_client_smoke.py` against the release binary using the official MCP Python SDK, version 1.26.0, covering both Streamable HTTP and `stdio` MCP fixtures.

## Hardened isolation

Opt-in Linux `bubblewrap` namespace isolation (`--isolate`) is implemented and verified on Linux; see [ISOLATE_DESIGN.md](ISOLATE_DESIGN.md). Landlock and seccomp defense in depth, hash-chained tamper-evident audit logs, and post-v1.0 macOS/WSL backends remain future work; see [ISOLATION_OPTIONS.md](ISOLATION_OPTIONS.md).
