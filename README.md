# Release Guard

[![CI](https://github.com/midsonlajeanty/release-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/midsonlajeanty/release-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/midsonlajeanty/release-guard)](https://github.com/midsonlajeanty/release-guard/releases)
[![License](https://img.shields.io/github/license/midsonlajeanty/release-guard)](LICENSE)

Can this revision ship? Release Guard runs open-source scanners on your project, scores the result and returns a decision with its evidence: `READY`, `READY WITH CONDITIONS`, `BLOCKED` or `INCONCLUSIVE`. Use it as a CLI, in CI, or from a coding agent.

```text
$ release-guard audit
Decision   BLOCKED
Score      77/100  (security 52, quality 83)
Coverage   49% of applicable controls executed, confidence medium
Findings   3 critical, 22 high, 24 medium, 11 low, 4 info (open)
```

`READY` is not a guarantee: every report lists what was not checked.

## Quick start

```sh
go install github.com/midsonlajeanty/release-guard/cmd/release-guard@latest
release-guard doctor                      # missing scanners
release-guard audit                       # every applicable audit
release-guard fix-plan                    # what to fix first
release-guard verify                      # confirm the fixes
```

Binaries, signature checks, agent plugins (Claude Code, Codex, Cursor, Gemini, MCP) and CI setup: [docs/INSTALL.md](docs/INSTALL.md).

Scanners may send package names and versions to vulnerability databases, never source code; `--offline` blocks the network. Project code runs only with `--allow-exec`. Use `--private` for a private project to leave open-source checks out.

## Documentation

- [Usage](docs/USAGE.md): commands, configuration, permissions, data and network, troubleshooting
- [Audit catalog](docs/AUDIT-CATALOG.md) and [supported stacks](docs/SUPPORT-MATRIX.md)
- [Implementation status](docs/IMPLEMENTATION-STATUS.md) and [changelog](CHANGELOG.md)

## Community

[Contributing guide](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md), [support](SUPPORT.md) and [security policy](SECURITY.md). If Release Guard helps you, you can [support its development](https://buymeacoffee.com/midsonlajeanty).

## License

[Apache License 2.0](LICENSE). Copyright 2026 Louis Midson Lajeanty.
