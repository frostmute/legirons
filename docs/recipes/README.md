# Agent Integration Recipes

Copy-paste setups for running local coding agents under LegIrons. Every recipe uses `legiron` on Linux, intercepts managed CLI tools (`git`, `gh`, `npm`, `cargo`, `kubectl`, `terraform`, plus custom `[cli.<tool>]` rules), and mediates MCP servers via Streamable HTTP (`$LEGIRON_MCP_URL/<server>`) or supervisor-spawned `stdio` transports.

> **Cooperative boundary reminder:** In default mode (without `--isolate`), CLI and MCP mediation are cooperative. An agent that invokes `/usr/bin/git`, modifies `PATH`, or calls an upstream MCP endpoint directly bypasses LegIrons. Add `--isolate` on Linux for opt-in `bubblewrap` namespace isolation (blocks direct network egress). See [THREAT_MODEL.md](../THREAT_MODEL.md) and [ISOLATE_DESIGN.md](../ISOLATE_DESIGN.md).

## Recipes

- [Claude Code](claude-code.md) — `legiron run --policy ./legiron.toml claude` + MCP HTTP config
- [OpenAI Codex CLI](codex.md) — `legiron run --policy ./legiron.toml codex` + stricter defaults
- [Aider & terminal agents](aider-and-terminal-agents.md) — Aider, Cursor terminal, and generic shell wrappers
- [Generic shell](generic-shell.md) — quick verification and auditing workflow

## Detecting bypassed CLI calls

LegIrons logs every managed CLI invocation that traverses `wrappers/<tool>` as `tool.request` / `tool.allow` / `tool.deny` in `events.jsonl`. To check whether an agent actually used the wrapper:

```bash
legiron runs show latest
legiron runs tail latest --json | grep -E '"tool":"(git|gh|npm|cargo|kubectl|terraform)"'
```

If an agent pushes commits, merges a PR, or modifies history without a corresponding `tool.request` event, it invoked the binary by absolute path (outside `--isolate` overlays), altered `PATH`, or used an alternate library/API (such as `libgit2` or the GitHub API).

## Verifying any recipe policy

Before launching an agent, validate the policy file and explain representative actions:

```bash
legiron policy check ./legiron.toml --check-secrets
legiron policy explain ./legiron.toml git push origin main
legiron policy explain ./legiron.toml gh -R org/repo pr merge 42
legiron policy explain ./legiron.toml mcp github merge_pull_request
```
