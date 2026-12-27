# Aider, Cursor Terminal, and Other Terminal Agents

## Aider

Scaffold a generic policy and wrap `aider`:

```bash
legiron init --profile generic --output ./legiron.toml
legiron policy check ./legiron.toml
legiron run --policy ./legiron.toml aider
```

### Caveat: `GitPython` / direct library calls

Aider uses Git both through subprocess calls and `GitPython`. Subprocess `git` invocations resolved via `PATH` go through `wrappers/git`, but explicit executable paths or direct object-store writes do not. Always review `legiron runs show latest` after a session to confirm expected Git operations were observed.

## Cursor / VS Code integrated terminal

Start a supervised shell inside the IDE terminal:

```bash
legiron run --policy ./legiron.toml "$SHELL"
```

Commands you or a terminal agent run inside that subshell inherit the managed `PATH` (wrapping `git`, `gh`, `npm`, `cargo`, `kubectl`, `terraform`, and any custom `[cli.<tool>]` tools), `LEGIRON_CONTROL_SOCKET`, `LEGIRON_RUN_TOKEN`, `LEGIRON_WRAPPED_TOOLS`, `LEGIRON_MCP_URL`, and `LEGIRON_MCP_TOKEN`. The IDE's own GUI Git buttons and background extensions run outside that subshell and are **not** supervised.
