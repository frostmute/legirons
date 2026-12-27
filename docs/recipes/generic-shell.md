# Generic Shell Recipe

Use this recipe to verify LegIrons end to end or supervise any shell script or CLI agent.

## 1. Scaffold and check a policy

```bash
legiron init --profile generic --output ./legiron.toml
legiron policy check ./legiron.toml
legiron policy explain ./legiron.toml git status
legiron policy explain ./legiron.toml git push origin main
```

## 2. Run a supervised shell command

```bash
legiron run --policy ./legiron.toml sh -c 'git status; git push origin main'
```

When `git push` runs, LegIrons stops the child process group, flushes pre-prompt terminal input, and waits for a single decision on `/dev/tty` or the per-run operator console (`[a]` approve once, `[d]` deny, `[k]` kill run).

## 3. Inspect the audit log

```bash
legiron runs list --limit 5
legiron runs show latest
legiron runs tail latest --json
```

## Caveats

- Non-UTF-8 arguments to wrapped CLI tools fail closed.
- In default mode (without `--isolate`), processes that call `setsid` leave the original process group and are not terminated on shutdown.
- Built-in wrappers cover `git`, `gh`, `npm`, `cargo`, `kubectl`, and `terraform` (plus custom `[cli.<tool>]` sections); both Streamable HTTP and supervisor-spawned `stdio` MCP servers are supported.
