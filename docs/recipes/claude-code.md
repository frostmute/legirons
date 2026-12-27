# Claude Code Recipe

Run Claude Code under LegIrons with managed Git approvals and proxied GitHub/Stripe MCP servers.

## 1. Create a policy

```bash
legiron init --profile claude-code --output ./legiron.toml
legiron policy check ./legiron.toml
```

This scaffolds:
- Read-only Git commands (`status`, `diff`, `log`, `show`, `branch`, `rev-parse`) allowed.
- Local Git mutations (`add`, `commit`, `checkout`, `switch`, `restore`, `stash`, `fetch`) allowed and logged.
- `push`, `rebase`, `reset`, and `clean` require one-shot approval.
- `GITHUB_TOKEN` scrubbed from the child environment and injected into the proxied `github` MCP server.
- `delete_repository` denied; `create_pull_request`, `merge_pull_request`, and `push_files` require approval.

To add a strict Stripe MCP policy where writes are denied or require approval:

```toml
[secrets.stripe_live]
source = "env"
var = "STRIPE_API_KEY"
scrub_from_child = true

[mcp.servers.stripe]
url = "https://mcp.stripe.com/"
timeout_secs = 20
annotate_tools_list = true
default_decision = "deny"

[mcp.servers.stripe.auth]
type = "bearer"
secret = "stripe_live"

[mcp.servers.stripe.rules]
allow = ["list_customers", "retrieve_balance"]
require_approval = ["create_refund"]
deny = ["delete_customer"]
```

## 2. Configure Claude Code MCP settings

Point your `.mcp.json` (or user MCP config) at the per-run proxy URL and bearer token exported by LegIrons:

```json
{
  "mcpServers": {
    "github": {
      "type": "http",
      "url": "${LEGIRON_MCP_URL}/github",
      "headers": {
        "Authorization": "Bearer ${LEGIRON_MCP_TOKEN}"
      }
    }
  }
}
```

## 3. Launch under supervision

```bash
export GITHUB_TOKEN=ghp_...
legiron run --policy ./legiron.toml claude
```

Verify the child environment cannot see `GITHUB_TOKEN` and that MCP requests hit `events.jsonl`:

```bash
legiron runs tail latest --json | grep -E '"mcp.completed"|"approval.required"'
```

## Caveats

- In default mode (without `--isolate`), tools that invoke `/usr/bin/git` directly or use `git` via an SDK bypass the managed `PATH` wrapper.
- Both Streamable HTTP and supervisor-spawned `transport = "stdio"` MCP servers are supported; see [MCP.md](../MCP.md) for `secret_env` and `arg_rules` configuration.
- Secrets can also be loaded via `source = "command"` (e.g. `op read op://...` or `pass show ...`) or `source = "keychain"` (`secret-tool` on Linux).
- Because `LEGIRON_MCP_TOKEN` is intentionally in the child environment, a same-UID agent can inspect it.
