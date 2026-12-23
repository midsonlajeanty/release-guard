# ReleaseGuard

Can this revision ship? ReleaseGuard runs open-source scanners on your project, scores the result and returns a decision with its evidence: `READY`, `READY WITH CONDITIONS`, `BLOCKED` or `INCONCLUSIVE`. Use it as a CLI, in CI, or from a coding agent.

```text
$ releaseguard audit
Decision   BLOCKED
Score      77/100  (security 52, quality 83)
Coverage   49% of applicable controls executed, confidence medium
Findings   3 critical, 22 high, 24 medium, 11 low, 4 info (open)
```

`READY` is not a guarantee: every report lists what was not checked.

## Quick start

```sh
go install github.com/midsonlajeanty/releaseguard/cmd/releaseguard@latest
releaseguard doctor                      # missing scanners
releaseguard audit                       # every applicable audit
releaseguard fix-plan                    # what to fix first
releaseguard verify                      # confirm the fixes
```

Binaries, signature checks, agent plugins (Claude Code, Codex, Cursor, Gemini, MCP) and CI setup: [Install](INSTALL.md).

Scanners may send package names and versions to vulnerability databases, never source code; `--offline` blocks the network. Project code runs only with `--allow-exec`. Use `--private` for a private project to leave open-source checks out.

## Next steps

- [Install](INSTALL.md): binaries, signature checks, agent plugins and CI
- [Usage](USAGE.md): commands, configuration, permissions, data and network, troubleshooting
- [Audit catalog](AUDIT-CATALOG.md) and [supported stacks](SUPPORT-MATRIX.md)
- [Changelog](https://github.com/midsonlajeanty/releaseguard/blob/main/CHANGELOG.md), [contributing guide](https://github.com/midsonlajeanty/releaseguard/blob/main/CONTRIBUTING.md) and [security policy](https://github.com/midsonlajeanty/releaseguard/blob/main/SECURITY.md)
