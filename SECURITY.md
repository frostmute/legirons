# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's private vulnerability reporting on this repository (Security tab -> Report a vulnerability). Do **not** open public issues for security-sensitive bugs.

Include:
- the affected commit or release version;
- your OS and kernel version;
- minimal reproduction steps; and
- which documented guarantee in [docs/GUARANTEES.md](docs/GUARANTEES.md) or [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) is violated.

## Supported versions

| Version | Supported |
| --- | --- |
| `0.2.x` / `master` (Linux) | Best-effort pre-1.0 fixes |
| `0.1.x` | End of life; upgrade to `0.2.x` |

Non-Linux platforms (macOS, BSD, Windows/WSL) are not officially supported before v1.0.

## Scope and non-vulnerabilities

LegIrons is **not** a same-UID sandbox. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before filing a report. The following are explicitly **out of scope / not vulnerabilities** in the current cooperative mode:

- A malicious same-UID process bypassing the managed-`PATH` Git wrapper (absolute path, modified `PATH`, Git alias, alternate binary).
- A client bypassing the loopback MCP proxy and connecting directly to the internet.
- A descendant escaping cleanup via `setsid` or changing process groups.
- Same-UID inspection of environment variables, `ptrace`, process memory, printed console URLs, or modification/deletion of `~/.local/state/legiron/runs/`.
- Incomplete redaction of short (< 8 bytes), encoded, transformed, partial, or unknown secrets, JSON object keys, child stdout/stderr, or upstream responses.
- Upstream actions completing after Kill once request bytes were already delivered.
- Attacks requiring root, kernel exploits, or a compromised host.

Violations *within* the documented guarantees—for example, executing an unapproved Git push through the managed wrapper, bypassing console authentication/Origin checks, or leaking a scrubbed secret variable into the child environment—**are** in scope.
