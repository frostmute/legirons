# Operator Console

Every run prints one URL:

```text
legiron: operator console: http://127.0.0.1:<ephemeral-port>/#token=<console-token>
```

Open that exact URL locally. The server binds only numeric IPv4 loopback and lives only for the run. The fragment is not sent in the HTTP request; `app.js` reads `#token=`, immediately removes the fragment with `history.replaceState`, retains the token only in its closure, and sends it as `Authorization: Bearer ...` for JSON API calls. Do not paste or publish the URL while the run is live.

## Capabilities

The console displays the live command, PID, elapsed time, cwd, status, exact enforcement manifest, at most 100 of the server's 200 in-memory activity rows, and the single active approval. It can approve once, deny, or Kill Run through the same `ApprovalCoordinator`, exact-action binding, durable audit ordering, authorization gate, and process-group cleanup used by the terminal. Opt-in `--notify` (desktop notification via `notify-send`/`osascript` with URL fragments stripped and secrets redacted) and `--bell` alert when an approval becomes active without altering the approval boundary.

Terminal and web resolvers race on one state transition: first valid resolution wins; a later or non-active resolution receives HTTP 409 and cannot create a second decision. A web Kill of an active approval records `approval.killed` with `source: "web"`; other invalidations remain `approval.cancelled`. A global Kill without an active approval records only `run.kill_requested`.

## Security model and HTTP limits

Assets are embedded in `legiron`; no Node runtime or separate files are required at runtime. Static assets are unauthenticated, but every API request requires the bearer token. Mutations additionally require the exact loopback `Origin` and `Host`, an exact `application/json` `{}` body, and an open run-control gate. Accepted mutations return 202, stale approvals return 409, and mutations after controls close return 410. Responses use no-store, restrictive CSP, no-sniff, no-referrer, frame-denial, same-origin opener/resource, and restricted permissions headers.

`GET /api/v1/state` is a bounded snapshot maintained in memory. It does not poll or parse `events.jsonl`; JSONL remains the durable forensic record. The HTTP listener is shut down after final `process.exit` recording and before `legiron run` returns.

The console shows audit writer health separately from its connection status. If recording an event fails, audit health becomes `failed` for the rest of the run, including when the console remains connected. The failed event is not added to the activity list.

The operator console uses an owned bounded `std::net` HTTP implementation:
- exactly four workers consume an admission queue of 16 connections; excess connections are closed;
- each accepted connection has one absolute two-second request deadline, with reads and writes bounded to 200-millisecond idle intervals;
- the combined request-line/header buffer is capped at 8 KiB and 32 parsed headers;
- POST requires `Content-Length: 2` and the exact body `{}`;
- each connection serves one request and responds with `Connection: close`;
- the nonblocking accept loop polls at 10-millisecond intervals; and
- console shutdown closes mutations and tracked streams, then joins the accept thread and workers.

## Local bare-remote console demonstration

Use only a temporary working repository, temporary `HOME`, and local bare Git remote. Launch the release binary under a real controlling PTY:

```bash
HOME="$root/home" ./target/release/legiron run sh
```

Capture the printed fragment URL without placing its token in shell history or process argv. Open it locally, or keep the token in a small Python HTTP client's memory. Verify:

1. `GET /api/v1/state` reports the live command/PID/cwd/status, the enforcement manifest, bounded activity, and at most one pending approval.
2. A managed `git status` executes normally.
3. Web Deny returns 202, preserves the bare ref, records `approval.denied` with `source: "web"` before `tool.deny`, and a second decision for that ID returns 409.
4. Web Approve Once returns 202, advances the bare ref to exactly the pending local commit, and records `approval.approved` with `source: "web"` before `tool.allow`.
5. Web Kill during a pending push returns 202, preserves the ref, records `approval.killed`, `tool.deny`, and `run.kill_requested`, closes further mutations with 410, performs bounded cleanup, and ends with `process.exit`.
6. Global Kill without an approval records `run.kill_requested` without `approval.killed`.
7. Terminal `a`, `d`, and `k` still resolve the same coordinator and record `source: "terminal"`.

After every run, require `control.sock`, `run.lock`, and `wrappers/` to be absent and the printed HTTP listener to reject connections. Inspect JSONL only after the run for causal ordering; do not use it to drive live state.
