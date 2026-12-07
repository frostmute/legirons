# Legirons

Legirons is an unprivileged Unix supervisor. It enforces the lifecycle of the root child and members that remain in its original process group, observes its own audit events, and **cooperatively intercepts** Git commands resolved through a managed child `PATH` and MCP traffic routed through its optional proxy. It is not a same-UID sandbox.

**MCP deployment limits**

- **Embedded supervisors:** For hostname-based MCP upstreams, call `Supervisor::set_resolver_executable` with a compatible `ma` executable before starting the run. If none is configured, startup fails before launching the child with `MCP server <name> requires a configured resolver executable`. Numeric upstream addresses do not require a helper. A nonempty but unusable helper path can instead fail when a request is made.
- **Platform verification:** The MCP transport and its cancellation behavior have been tested on Linux, not macOS or BSD.
- **Security boundary:** Legirons is not a same-UID sandbox. Literal secret redaction does not reliably protect encoded, transformed, partial, short, or unknown secrets.

## Usage

```bash
cargo build --release
./target/release/ma run <command> [args...]
```

Shell flags do not require a separator:

```bash
./target/release/ma run sh -c 'git status; git diff; git push origin main'
```

Without a policy file, managed Git policy allows `status`, `diff`, `log`, `show`, `branch`, and `rev-parse`; allows and logs local operations such as `add`, `commit`, `checkout`, `switch`, and `restore`; and allows and logs unknown subcommands. Syntactically explicit `push` requires one human approval when it reaches the wrapper:

```text
LEGIRONS APPROVAL
  git push origin main
  cwd:  /home/user/project
  rule: git.push
  [a] approve once  [d] deny  [k] kill run
```

The Git decision is valid for that exact executable, UTF-8 argv, and cwd once only. A decision must be entered **after the prompt appears** as a fresh, Enter-terminated line whose ASCII-whitespace-trimmed content is exactly one letter: `a`, `d`, or `k` (case-insensitive). `a` permits that invocation, `d` denies it, and `k` denies it and terminates the supervised run through the existing bounded process-group cleanup. Text containing a decision letter is not a decision. The request expires after five minutes, including time waiting behind earlier requests. Common global Git options are normalized before classification; configured aliases remain unknown operations and therefore follow the default decision. There are no remembered decisions, policy-editing controls, daemon, or persistent service.

## Policy, MCP, and secrets

Pass a version-1 TOML policy explicitly; it is not loaded automatically:

```bash
./target/release/ma run --policy ./legirons.example.toml <command> [args...]
```

See [legirons.example.toml](legirons.example.toml) for Git rules, named environment secrets, and GitHub and Stripe MCP server examples. Set the referenced environment variables before launching, or modify the example to match your setup; every configured secret is loaded before the child starts, including secrets for servers you do not use. Missing, empty, or invalid secrets and invalid policy configuration fail startup.

`[cli.git]` is optional; absent it, the built-in Git policy above applies. Git operation names are normalized to lowercase. MCP tool names are matched exactly within each configured server. Both policy rule sets use exact names, with precedence `deny`, `require_approval`, `allow_and_log`, then `allow`; unmatched names use the configured `default_decision`. Unknown MCP servers are denied. A policy can deliberately change the Git default or require approval for different operations; aliases and other wrapper bypasses are not expanded into their underlying operations.

With any policy file, the child receives `MA_MCP_URL` (the loopback base URL ending in `/mcp`) and `MA_MCP_TOKEN`. Configure an MCP client to use Streamable HTTP at `$MA_MCP_URL/<server-id>` with `Authorization: Bearer $MA_MCP_TOKEN`. The proxy accepts POST, GET, and DELETE; POST permits initialization, selected notifications, ping, tool listing/discovery, and `tools/call`, rejecting other methods. Tool calls are evaluated before forwarding; an approval binds the server, tool, and recursively key-sorted canonical JSON arguments and their SHA-256 hash. The same one-shot terminal/web coordinator handles Git and MCP approvals. Optional `annotate_tools_list` appends policy badges to tool descriptions; it is informational, not a replacement for enforcement.

Upstreams require HTTPS, except literal `http://127.0.0.1` endpoints; URLs are validated before the child starts, and redirects and environment-configured HTTP proxies are disabled. The proxy forwards selected MCP session/protocol headers, supports JSON and event-stream responses, and uses the named secret as an upstream bearer token when configured. It is a cooperative route, not a network firewall: clients can bypass it and connect directly.

Secrets support `source = "env"` with `var`, or `source = "file"` with `path`. File loading removes one trailing LF and optional preceding CR. Values must be nonempty ASCII graphic characters. Environment sources default to `scrub_from_child = true`; setting it false retains the variable, and `PATH` cannot be scrubbed because the Git wrapper needs it. Scrubbing does not hide readable secret files, other copies of a value, or same-UID process memory. Do not put secrets in command arguments.

For configured policies, Legirons replaces literal occurrences of loaded secrets of at least eight bytes in its metadata, audit event values, and approval displays. This is not general data-loss prevention: shorter, transformed, encoded, partial, or unknown secrets, JSON object keys, child output, and upstream responses can still disclose sensitive data. Restrict access to run files and review what is sent to tools.

DNS names are resolved in a cancellable helper process; connection attempts use nonblocking sockets with cancellation polling. Closing the authorization gate cancels the helper and active upstream work and prevents new proxy request writes. It cannot retract bytes already delivered: an upstream operation may complete after Kill. Shutdown still depends on normal OS scheduling, process spawn, and kernel behavior; pathological stalls are not covered by a hard deadline.

## Operator console

Every run prints one URL:

```text
legirons: operator console: http://127.0.0.1:<ephemeral-port>/#token=<console-token>
```

Open that exact URL locally. The server binds only numeric IPv4 loopback and lives only for the run. The fragment is not sent in the HTTP request; `app.js` reads `#token=`, immediately removes the fragment with `history.replaceState`, retains the token only in its closure, and sends it as `Authorization: Bearer ...` for JSON API calls. Do not paste or publish the URL while the run is live.

The console displays the live command, PID, elapsed time, cwd, status, exact enforcement manifest, at most 100 of the server's 200 in-memory activity rows, and the single active approval. It can approve once, deny, or Kill Run through the same `ApprovalCoordinator`, exact-action binding, durable audit ordering, authorization gate, and process-group cleanup used by the terminal. Terminal and web resolvers race on one state transition: first valid resolution wins; a later or non-active resolution receives HTTP 409 and cannot create a second decision. A web Kill of an active approval records `approval.killed` with `source: "web"`; other invalidations remain `approval.cancelled`. A global Kill without an active approval records only `run.kill_requested`.

Assets are embedded in `ma`; no Node runtime or separate files are required at runtime. Static assets are unauthenticated, but every API request requires the bearer token. Mutations additionally require the exact loopback `Origin` and `Host`, an exact `application/json` `{}` body, and an open run-control gate. Accepted mutations return 202, stale approvals return 409, and mutations after controls close return 410. Responses use no-store, restrictive CSP, no-sniff, no-referrer, frame-denial, same-origin opener/resource, and restricted permissions headers.

`GET /api/v1/state` is a bounded snapshot maintained in memory. It does not poll or parse `events.jsonl`; JSONL remains the durable forensic record. The HTTP listener is shut down after final `process.exit` recording and before `ma run` returns.

The console shows audit writer health separately from its connection status. If recording an event fails, audit health becomes `failed` for the rest of the run, including when the console remains connected. The failed event is not added to the activity list.

## Enforcement provenance

Every `metadata.json` contains a structured manifest so events cannot be presented as stronger than their boundary:

| Capability | Level | Mechanism | Exact scope |
| --- | --- | --- | --- |
| Audit | `observe` | `local_jsonl` | Events emitted by Legirons |
| Git | `cooperative` | `managed_path_wrapper` | Git resolved through the supplied child `PATH` |
| Process lifecycle | `enforced` | `direct_child_launch_wait` | Root child |
| Process-group cleanup | `enforced` | `unix_process_group_signaling` | Members remaining in the original process group |
| MCP proxy (with policy) | `cooperative` | `loopback_http_proxy` | MCP traffic routed through `MA_MCP_URL` |
| Credential broker (with configured secrets) | `enforced` | `supervisor_env_scrub_inject` | Configured environment variables marked for scrubbing; no filesystem or same-UID isolation |

Tool events remain factual `tool.request`, `approval.required`, `approval.activated`, `approval.approved`, `approval.denied`, `approval.killed`, `approval.expired`, `approval.cancelled`, `tool.allow`, `tool.deny`, and `run.kill_requested` records. `approval.killed` means an operator explicitly chose Kill and includes `source: "terminal"` or `"web"`; `approval.cancelled` represents other invalidation, including queued requests cancelled by a run Kill. “Blocked” means blocked through the managed wrapper, not impossible to perform another way.

For an authorized MCP tool call, `tool.allow` carries a generated `request_id` shared with a subsequent `mcp.completed` event. Its `elapsed_ms` measures from authorization to the end of response forwarding. `success` means the HTTP response was forwarded successfully, `upstream_error` means the upstream request or response failed, and `interrupted` covers other incomplete forwarding, including cancellation and client disconnect. A successful HTTP response can still contain an MCP-level error. If the audit writer fails, the completion cannot be recorded and an error is reported on standard error.

## What Legirons Guarantees Today

Within the scopes above, Legirons:

- launches the root child in a new Unix process group using `setpgid` semantics and waits for that child;
- forwards SIGINT as SIGINT and SIGTERM as SIGTERM, preserving conventional statuses 130 and 143;
- after root exit, first closes the authorization gate, then cancels pending approvals, checks the exact original process group, terminates remaining members with bounded TERM/KILL escalation, and keeps run-state cleanup ordered;
- records `supervisor.descendant_detected` and `supervisor.cleanup` only when original-group descendants remain; `process.exit` is always the final event;
- evaluates managed Git requests before execution and fails closed when wrapper IPC, authentication, peer validation, policy audit, terminal ownership, approval timeout, cancellation, or response handling fails. An audit failure before authorization denies the action; an audit failure while recording Kill or terminal-failure cancellation cannot resume the stopped group or skip supervisor cleanup.
- serializes concurrent approvals FIFO; every request has a unique `approval_...` identity and can leave `Pending` exactly once;
- binds a Git approval to one immutable canonical executable, argv, and cwd, echoes that binding in the authorization response, and has the wrapper compare it with its captured action before `exec`; MCP approvals bind the server, tool, and canonical arguments;
- appends and `sync_data`s each complete event while holding one shared writer lock; for an approved action, `approval.approved` is durable before `tool.allow`, and `tool.allow` is durable before authorization returns to the wrapper;
- invokes only the canonical absolute Git executable resolved before child `PATH` mutation after an intercepted allow;
- creates the random run leaf and wrapper directory at `0700`, and creates metadata, events, and the control socket at `0600`;
- creates `metadata.json` and `events.jsonl` exclusively without following the final symlink;
- retains one shared `O_APPEND` event descriptor across all writer clones, so renaming, unlinking, or replacing `events.jsonl` cannot redirect later writes;
- gives the child `LEGIRONS_CONTROL_SOCKET` and `LEGIRONS_RUN_TOKEN` for wrapper access, and, when a policy is supplied, `MA_MCP_URL` and `MA_MCP_TOKEN` for proxy access;
- maintains one bounded `RunState` snapshot in memory for the console while retaining JSONL as the forensic record;
- binds the per-run HTTP server exactly to `127.0.0.1` on an ephemeral port, authenticates APIs with a separate random fragment token, and closes mutations before authorization/process cleanup;
- resolves terminal and web decisions through one first-winner state transition and records the winning source; and
- serves fixed embedded assets with restrictive browser-origin and content-security headers, then closes the listener before `ma run` returns.

The event descriptor and per-record `sync_data` guarantees are scoped. A successful sync establishes the required authorization ordering, but does not make the audit tamper-proof or always discoverable: after rename, records follow the original inode; after unlink, writes continue to the open inode but become unreachable and disappear when the final descriptor closes. Same-UID truncation or modification through another descriptor is not prevented. Any append or sync failure permanently poisons the writer and all subsequent managed actions fail closed.

## What Legirons Does NOT Guarantee Yet

Legirons does not guarantee:

- containment of a malicious same-UID process;
- interception of absolute Git paths, a child-modified `PATH`, configured aliases, alternate binaries, or unrelated tools;
- an unforgeable endpoint against a same-UID child that can substitute inherited socket/token environment;
- prevention of deliberate `setsid`/process-group escape;
- cleanup of processes that leave the original process group;
- tamper-proof or always-discoverable audit state against the same UID;
- protection from same-UID environment inspection, `ptrace`, debugger access, or run-state mutation where the OS permits it;
- filesystem, network, syscall, namespace, resource, or credential isolation;
- protection against root, a kernel exploit, or a compromised host;
- transparent forwarding of non-UTF-8 Git argv, which fails closed;
- interception of MCP clients that bypass the loopback proxy or protection of credentials accessible through other paths;
- complete secret redaction, rollback of an upstream action already delivered before Kill, or a hard shutdown deadline under pathological kernel or process-spawn stalls;
- terminal approval when no usable controlling terminal exists or terminal ownership cannot be transferred safely; a registered live web resolver may instead keep the request pending and resolve it, while the request fails closed when no resolver is available or after the five-minute deadline;
- persistent, session-wide, or reusable approval authority;
- remote console access, TLS, multiple operators, user accounts, sessions, persistent history, or cross-run control;
- secrecy from malicious same-UID processes that can inspect the operator's terminal, browser, or process memory, or steal the printed console URL; or
- browser security if the operator loads modified assets, disables browser protections, or exposes the loopback port through another proxy.

A same-UID process cannot be perfectly contained by a same-UID userspace supervisor without stronger OS isolation primitives. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Run state and shutdown

Each run creates `~/.ma/runs/<random-run-id>/`:

- `metadata.json` (`0600`): exclusively created run metadata and enforcement provenance; it is never overwritten by Legirons, but remains mutable by the same UID;
- `events.jsonl` (`0600`): append records written through one retained descriptor;
- `control.sock` (`0600`): authenticated per-run Unix socket, removed only if its device/inode still matches the socket Legirons bound; and
- `wrappers/git` inside `wrappers/` (`0700`): a temporary symlink to canonical `ma`.

When the run directory path exceeds the Unix socket address limit, the control socket instead lives in a private `0700` per-run directory under `/tmp`. Legirons removes that directory after closing and removing its socket.

Root-child exit first closes console mutations and the wrapper authorization gate, then cancels pending approvals before original-group cleanup. Supervisor shutdown and signals do the same; a wrapper disconnect cancels its own request. Choosing Kill closes the approval queue: the active request becomes `approval.killed`, every queued request is cancelled without receiving a prompt, authorization and console mutation gates close, and the supervisor uses the shared bounded process-group termination path. Shutdown invalidates the wrapper token before joining IPC handlers, verifies/removes only the original socket entry, removes only the expected `wrappers/git` entry, and then removes the wrapper directory only if empty. Unexpected attacker-added wrapper contents are left in place and reported rather than recursively deleted. Cleanup attempts every independent leg even when an audit, socket, wrapper, process, or console leg fails. After final `process.exit`, the loopback listener is closed before `ma run` returns.

## Approval terminal and platform behavior

The supervisor opens `/dev/tty` directly with a close-on-exec descriptor; approval threads never compete for inherited stdin. When an approval reaches the front of the FIFO queue, Legirons stops the original child process group, transfers terminal foreground ownership to the supervisor with `tcsetpgrp` while blocking `SIGTTOU` in that thread, briefly resumes the child in the background so a queued child read is stopped by `SIGTTIN`, and stops the group again. It then calls `tcflush(..., TCIFLUSH)` **before rendering the prompt**, discarding terminal input queued before that prompt. Consequently a prewritten `a\n` cannot authorize or execute the action: only a fresh post-prompt, Enter-terminated line whose trimmed content is one case-insensitive `a`, `d`, or `k` is a decision. It then restores the child foreground group and sends `SIGCONT` for approve, deny, and expiry. Kill keeps terminal ownership with the supervisor and reuses the bounded TERM/KILL path. Queue time counts toward the five-minute deadline.

Absence of `/dev/tty` or a usable controlling terminal never implies consent. When a live web resolver is registered, the request remains pending for a web decision until its deadline or cancellation. Only when no usable resolver is available does the fail-closed sequence become `approval.required`, `approval.denied`, and `tool.deny`, with the reason `approval required but no operator terminal is available`. If a terminal path is available but terminal I/O or ownership transfer/read/restore fails, the request is cancelled and run termination is requested. Root exit, supervisor shutdown, and wrapper disconnect likewise cancel unresolved approvals exactly once.

- Linux validates the connecting UID with `SO_PEERCRED`.
- macOS, FreeBSD, OpenBSD, NetBSD, and DragonFly validate it with `getpeereid`.
- Other Unix targets use the token-only fallback and must not be treated as equivalent peer provenance.

Credential lookup failure or UID mismatch rejects a connection before request bytes are read or tool events are recorded. A matching UID is defense in depth, not wrapper identity: the supervised command intentionally has the same UID and token.

Approval terminal ownership requires Unix process groups, `/dev/tty`, `tcgetpgrp`/`tcsetpgrp`, and Unix signals. Linux and macOS/BSD share that mechanism and the POSIX negative-PGID cleanup design. Linux regression tests can additionally recognize `/proc` zombie state; other systems must use bounded process-existence observation. Unix socket pathname limits, mode enforcement details, terminal/job-control behavior, and same-UID inspection controls vary by platform.

## Deliberate escape limitation

A regression fixture calls `libc::setsid` and proves that the escaped helper survives cleanup of the original process group. The fixture is guarded and self-expires; it exists to prevent future claims of complete process-tree containment. Legirons deliberately does not crawl descendant PIDs to solve this limitation.

## Source layout

```text
src/
├── main.rs        multicall ma/git entry point
├── cli.rs         CLI and private random run-leaf creation
├── supervisor.rs  root lifecycle, console lifecycle, and original-group cleanup
├── approval.rs    shared FIFO one-shot terminal/web approval state machine
├── control.rs     shared authorization gate and one-shot run Kill control
├── run_state.rs   bounded in-memory live state and activity projection
├── console.rs     ephemeral loopback HTTP server and embedded asset routing
├── console/       CSP-compatible HTML, CSS, and JavaScript operator UI
├── events.rs      enforcement manifest, live recorder, and retained-fd audit writer
├── mcp.rs         cooperative loopback MCP proxy
├── secrets.rs     secret loading, child environment scrubbing, and redaction
├── ipc.rs         bounded authenticated Unix IPC and peer UID validation
├── policy.rs      deterministic managed Git policy
├── wrappers.rs    executable discovery and targeted wrapper cleanup
└── lib.rs         library exports for integration tests
```

## Verification

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --test milestone4_core
cargo test --test milestone4
cargo test --test milestone3
cargo test --test process_group_regression -- --test-threads=1
cargo test --all-targets -- --test-threads=1
cargo build --release
```

Linux CI also runs `tests/mcp_client_smoke.py` against the release binary using the official MCP Python SDK, version 1.26.0, and a local upstream fixture.

### Local bare-remote console demonstration

Use only a temporary working repository, temporary `HOME`, and local bare Git remote. Launch the release binary under a real controlling PTY:

```bash
HOME="$root/home" ./target/release/ma run sh
```

Capture the printed fragment URL without placing its token in shell history or process argv. Open it locally, or keep the token in a small Python HTTP client's memory. Verify:

1. `GET /api/v1/state` reports the live command/PID/cwd/status, the enforcement manifest, bounded activity, and at most one pending approval.
2. A managed `git status` executes normally.
3. Web Deny returns 202, preserves the bare ref, records `approval.denied` with `source: "web"` before `tool.deny`, and a second decision for that ID returns 409.
4. Web Approve Once returns 202, advances the bare ref to exactly the pending local commit, and records `approval.approved` with `source: "web"` before `tool.allow`.
5. Web Kill during a pending push returns 202, preserves the ref, records `approval.killed`, `tool.deny`, and `run.kill_requested`, closes further mutations with 410, performs bounded cleanup, and ends with `process.exit`.
6. Global Kill without an approval records `run.kill_requested` without `approval.killed`.
7. Terminal `a`, `d`, and `k` still resolve the same coordinator and record `source: "terminal"`.

After every run, require `control.sock` and `wrappers/` to be absent and the printed HTTP listener to reject connections. Inspect JSONL only after the run for causal ordering; do not use it to drive live state.

## Dependencies and future isolation

Runtime dependencies are listed in `Cargo.toml`. The operator console uses an owned bounded `std::net` HTTP implementation: exactly four workers consume an admission queue of 16 connections, and excess connections are closed. Each accepted connection has one absolute two-second request deadline, with reads and writes bounded to 200-millisecond idle intervals; the combined request-line/header buffer is capped at 8 KiB and 32 parsed headers, while POST requires `Content-Length: 2` and the exact body `{}`. Each connection serves one request and responds with `Connection: close`; the nonblocking accept loop polls at 10-millisecond intervals. Console shutdown closes mutations and tracked streams, then joins the accept thread and workers. MCP transport cancellation and its limits are described above.

For a future opt-in hardened Linux mode, the current recommendation is a bubblewrap-backed namespace boundary with an explicit filesystem view and no network by default, failing closed when unavailable. Landlock and seccomp may later add defense in depth. Comparable macOS semantics likely require a VM-backed backend or a deliberately narrower contract. These are future options only; see [docs/ISOLATION_OPTIONS.md](docs/ISOLATION_OPTIONS.md).
