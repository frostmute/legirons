# Policy, MCP Proxy, and Secrets

## Deployment limits

- **Embedded supervisors:** For hostname-based MCP upstreams, call `Supervisor::set_resolver_executable` with a compatible `legiron` executable before starting the run. If none is configured, startup fails before launching the child with `MCP server <name> requires a configured resolver executable`. Numeric upstream addresses do not require a helper. A nonempty but unusable helper path can instead fail when a request is made.
- **Platform verification:** The MCP transport and its cancellation behavior have been tested on Linux, not macOS or BSD.
- **Security boundary:** LegIrons is not a same-UID sandbox. Literal secret redaction does not reliably protect encoded, transformed, partial, short, or unknown secrets.

## Policy configuration

Pass a version-1 TOML policy explicitly; it is not loaded automatically:

```bash
./target/release/legiron run --policy ./legirons.example.toml <command> [args...]
```

See [../legirons.example.toml](../legirons.example.toml) for Git rules, named environment secrets, and GitHub and Stripe MCP server examples. Set the referenced environment variables before launching, or modify the example to match your setup; every configured secret is loaded before the child starts, including secrets for servers you do not use. Missing, empty, or invalid secrets and invalid policy configuration fail startup.

`[cli.git]` is optional; absent it, the built-in Git policy in [GUARANTEES.md](GUARANTEES.md) applies. Git operation names are normalized to lowercase. MCP tool names are matched exactly within each configured server. Both policy rule sets use exact names, with precedence `deny`, `require_approval`, `allow_and_log`, then `allow`; unmatched names use the configured `default_decision`. Unknown MCP servers are denied. A policy can deliberately change the Git default or require approval for different operations; aliases and other wrapper bypasses are not expanded into their underlying operations.

## Cooperative MCP proxy

With any policy file, the child receives `LEGIRON_MCP_URL` (the loopback base URL ending in `/mcp`) and `LEGIRON_MCP_TOKEN`. Configure an MCP client to use Streamable HTTP at `$LEGIRON_MCP_URL/<server-id>` with `Authorization: Bearer $LEGIRON_MCP_TOKEN`.

The proxy accepts POST, GET, and DELETE; POST permits initialization, selected notifications, ping, tool listing/discovery, and `tools/call`, rejecting other methods. Tool calls are evaluated before forwarding; an approval binds the server, tool, and recursively key-sorted canonical JSON arguments and their SHA-256 hash. The same one-shot terminal/web coordinator handles Git and MCP approvals. Optional `annotate_tools_list` appends policy badges to tool descriptions; it is informational, not a replacement for enforcement.

Upstreams require HTTPS, except literal `http://127.0.0.1` endpoints; URLs are validated before the child starts, and redirects and environment-configured HTTP proxies are disabled. The proxy forwards selected MCP session/protocol headers, supports JSON and event-stream responses, and uses the named secret as an upstream bearer token when configured. It is a cooperative route, not a network firewall: clients can bypass it and connect directly.

DNS names are resolved in a cancellable helper process (`--legiron-internal-resolve`); connection attempts use nonblocking sockets with cancellation polling. Closing the authorization gate cancels the helper and active upstream work and prevents new proxy request writes. It cannot retract bytes already delivered: an upstream operation may complete after Kill. Shutdown still depends on normal OS scheduling, process spawn, and kernel behavior; pathological stalls are not covered by a hard deadline.

## Secrets and redaction

Secrets support `source = "env"` with `var`, or `source = "file"` with `path`. File loading removes one trailing LF and optional preceding CR. Values must be nonempty ASCII graphic characters. Environment sources default to `scrub_from_child = true`; setting it false retains the variable, and `PATH` cannot be scrubbed because the Git wrapper needs it. Scrubbing does not hide readable secret files, other copies of a value, or same-UID process memory. Do not put secrets in command arguments.

For configured policies, LegIrons replaces literal occurrences of loaded secrets of at least eight bytes in its metadata, audit event values, and approval displays. This is not general data-loss prevention: shorter, transformed, encoded, partial, or unknown secrets, JSON object keys, child output, and upstream responses can still disclose sensitive data. Restrict access to run files and review what is sent to tools.
