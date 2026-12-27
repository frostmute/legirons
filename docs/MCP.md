# Policy, MCP Proxy, and Secrets

## Deployment limits

- **Embedded supervisors:** For hostname-based MCP upstreams, call `Supervisor::set_resolver_executable` with a compatible `legiron` executable before starting the run. If none is configured, startup fails before launching the child with `MCP server <name> requires a configured resolver executable`. Numeric upstream addresses do not require a helper. A nonempty but unusable helper path can instead fail when a request is made.
- **Platform verification:** The MCP transport and its cancellation behavior have been tested on Linux, not macOS or BSD.
- **Security boundary:** LegIrons is not a same-UID sandbox. Literal secret redaction does not reliably protect encoded, transformed, partial, short, or unknown secrets.

## Policy configuration

Pass a `version = 1` or `version = 2` TOML policy explicitly; it is not loaded automatically:

```bash
./target/release/legiron run --policy ./legirons.example.toml <command> [args...]
```

See [../legirons.example.toml](../legirons.example.toml) for CLI tool rules, named secrets (`env`, `file`, `command`, `keychain`), GitHub and Stripe MCP HTTP servers, `arg_rules`, and a commented `stdio` MCP example. Set referenced environment variables or helper credentials before launching, or modify the example to match your setup; every configured secret is loaded before the child starts, including secrets for servers you do not use. Missing, empty, or invalid secrets and invalid policy configuration fail startup.

`[cli.git]` is optional; absent it, the built-in Git policy in [GUARANTEES.md](GUARANTEES.md) applies. Built-in conservative profiles also apply to `gh`, `npm`, `cargo`, `kubectl`, and `terraform`, and any valid tool name can be configured under `[cli.<tool>]` (excluding `.`, `..`, and case-insensitive `git`). Operations are normalized to lowercase, with custom `[cli.<tool>]` matching the longest subcommand prefix first after skipping leading global flags. MCP tool names are matched exactly within each configured server. Rule sets use precedence `deny`, `require_approval`, `allow_and_log`, then `allow`; unmatched names use the configured `default_decision`. Unknown MCP servers are denied. Policy `version = 2` (compatible with `version = 1`) adds `[[mcp.servers.<id>.arg_rules]]` with a JSON pointer `path` and exactly one operator (`eq`, `in`, `glob`, `lt`, `gt`); type mismatches fail closed. Check and explain rules before launching:

```bash
legiron policy check ./legiron.toml --check-secrets
legiron policy explain ./legiron.toml gh -R org/repo pr merge 42
legiron policy explain ./legiron.toml mcp github push_files '{"branch":"main"}'
```

## Cooperative MCP proxy

With any policy file, the child receives `LEGIRON_MCP_URL` (the loopback base URL ending in `/mcp`) and `LEGIRON_MCP_TOKEN`. Configure an MCP client to use Streamable HTTP at `$LEGIRON_MCP_URL/<server-id>` with `Authorization: Bearer $LEGIRON_MCP_TOKEN`.

The proxy accepts POST, GET, and DELETE; POST permits initialization, selected notifications, ping, tool listing/discovery, and `tools/call`, rejecting other methods. Tool calls are evaluated before forwarding; an approval binds the server, tool, and recursively key-sorted canonical JSON arguments and their SHA-256 hash. The same one-shot terminal/web coordinator handles Git and MCP approvals. Optional `annotate_tools_list` appends policy badges to tool descriptions; it is informational, not a replacement for enforcement.

Upstreams require HTTPS, except literal `http://127.0.0.1` endpoints; URLs are validated before the child starts, and redirects and environment-configured HTTP proxies are disabled. The proxy forwards selected MCP session/protocol headers, supports JSON and event-stream responses, and uses the named secret as an upstream bearer token when configured. Under `--isolate`, LegIrons bridges `mcp.sock` into the sandbox so clients still reach `$LEGIRON_MCP_URL/<server-id>` while direct egress is blocked. In default mode it is a cooperative route, not a network firewall: clients can bypass it and connect directly.

For `transport = "stdio"`, configure `command`, optional `args`, `env`, and `secret_env` (mapping child env var names to configured `[secrets.<name>]` keys). The supervisor spawns the stdio server in its own process group, strips `LEGIRON_*` variables, scrubs configured secret env vars, injects `env` and `secret_env`, enforces the same policy/`arg_rules` and one-shot approvals on `tools/call`, and terminates the server group on shutdown.

DNS names are resolved in a cancellable helper process (`--legiron-internal-resolve`); connection attempts use nonblocking sockets with cancellation polling. Closing the authorization gate cancels the helper and active upstream work and prevents new proxy request writes. It cannot retract bytes already delivered: an upstream operation may complete after Kill. Shutdown still depends on normal OS scheduling, process spawn, and kernel behavior; pathological stalls are not covered by a hard deadline.

## Secrets and redaction

Secrets support four sources:
- `source = "env"` with `var` (scrubbed from child by default; `scrub_from_child = false` retains it, and `PATH` cannot be scrubbed).
- `source = "file"` with `path`.
- `source = "command"` with `command`, optional `args`, and `timeout_secs` (default `10`). Runs directly via argv without a shell, caps stdout at 16 KiB, kills the helper on timeout, and fails closed on errors or timeouts without echoing helper stdout, stderr, or arguments.
- `source = "keychain"` with `service`, `account`, and `timeout_secs` (default `10`). Invokes `secret-tool lookup service <s> account <a>` on Linux or `security find-generic-password -s <s> -a <a> -w` on macOS using the same argv-only, timeout, and fail-closed helper path.

File, command, and keychain loading remove one trailing LF and optional preceding CR. All values must be nonempty ASCII graphic characters and are stored in zeroizing memory. Scrubbing does not hide readable secret files, other copies of a value, or same-UID process memory. Do not put secrets in command arguments.

For configured policies, LegIrons replaces literal occurrences of loaded secrets of at least eight bytes in its metadata, audit event values, approval displays, and opt-in desktop notifications. This is not general data-loss prevention: shorter, transformed, encoded, partial, or unknown secrets, JSON object keys, child output, and upstream responses can still disclose sensitive data. Restrict access to run files and review what is sent to tools.
