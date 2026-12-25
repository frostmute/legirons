# Agent Integration Recipes

Copy-paste setups for running local coding agents under LegIrons. Every recipe uses `legiron` on Linux and points MCP clients at the per-run loopback proxy (`$LEGIRON_MCP_URL/<server>`) using `$LEGIRON_MCP_TOKEN`.

> **Cooperative boundary reminder:** On Linux without future hardened isolation (`#24`), Git and MCP mediation are cooperative. An agent that invokes `/usr/bin/git`, modifies `PATH`, or calls an upstream MCP endpoint directly bypasses LegIrons. See [THREAT_MODEL.md](../THREAT_MODEL.md).

## Recipes

- [Claude Code](claude-code.md) — `legiron run --policy ./legiron.toml claude` + MCP HTTP config
- [OpenAI Codex CLI](codex.md) — `legiron run --policy ./legiron.toml codex` + stricter defaults
- [Aider & terminal agents](aider-and-terminal-agents.md) — Aider, Cursor terminal, and generic shell wrappers
- [Generic shell](generic-shell.md) — quick verification and auditing workflow

## Detecting bypassed Git calls

LegIrons logs every Git invocation that traverses `wrappers/git` as `tool.request` / `tool.allow` / `tool.deny` in `events.jsonl`. To check whether an agent actually used the wrapper:

```bash
legiron runs show latest
legiron runs tail latest --json | grep '"tool":"git"'
```

If an agent pushes commits or modifies history without a corresponding `tool.request` event for `git push`, it invoked Git by absolute path, altered `PATH`, or used an alternate Git library/API (such as `libgit2` or the GitHub API).

## Verifying any recipe policy

Before launching an agent, validate the policy file and explain representative actions:

```bash
legiron policy check ./legiron.toml
legiron policy explain ./legiron.toml git push origin main
legiron policy explain ./legiron.toml mcp github merge_pull_request
```
