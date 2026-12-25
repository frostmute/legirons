# OpenAI Codex CLI Recipe

Run OpenAI Codex CLI under LegIrons with `default_decision = "require_approval"` for unmatched Git operations.

## 1. Create a policy

```bash
legiron init --profile codex --output ./legiron.toml
legiron policy check ./legiron.toml
```

Differences from the `generic` profile:
- `cli.git.default_decision` is `"require_approval"`, so unexpected Git subcommands and aliases pause for operator review instead of running automatically.
- `push`, `rebase`, `reset`, and `clean` require explicit approval.
- Unrecognized Git global options are denied automatically (`git.unknown_global_option`).

## 2. Point MCP configuration at the proxy

Configure your Streamable HTTP MCP server entry to use the supervisor-exported base URL and token:

- URL: `${LEGIRON_MCP_URL}/github`
- Header: `Authorization: Bearer ${LEGIRON_MCP_TOKEN}`

## 3. Launch

```bash
export GITHUB_TOKEN=ghp_...
legiron run --policy ./legiron.toml codex
```

Check decisions before running:

```bash
legiron policy explain ./legiron.toml git push origin main
legiron policy explain ./legiron.toml mcp github delete_repository
```

## Caveats

- If Codex executes Git via an absolute path (`/usr/bin/git`), it bypasses `wrappers/git`. Audit `legiron runs show latest` to verify `tool.request` records appeared for expected Git actions.
- Only Streamable HTTP MCP upstreams are proxied in this version.
