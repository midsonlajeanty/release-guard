# Contributing

Thank you for helping. Release Guard is a security tool: correctness and honesty of results matter more than features.

## Setup

```sh
mise install                 # pinned Go and scanners from mise.toml
lefthook install             # pre-commit, commit-msg and pre-push hooks
go build ./...
go test -short ./...         # unit tests without real scanners
go test ./...                # includes real-scanner tests (scanners on PATH)
go test ./internal/benchmark -run TestFixtures -v
golangci-lint run ./...
```

## Rules

- Everything in the repository is in English. No em dash or typographic minus anywhere.
- Default to no comments: names and small functions carry meaning. A comment is allowed only for a reason the code cannot show (a third-party pitfall, an external constraint), in one or two lines.
- Conventional commits, one line: `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, `refactor: ...`, `ci: ...`, `chore: ...`. One coherent change per commit.
- Never weaken a security control, a threshold or a test to make a result pass. Never invent tool output or test results.
- A new adapter is `implemented` until a test runs the real tool on a fixture; then it may be marked `tested`.
- Fixtures contain synthetic flaws only. Do not commit real secrets or real-looking cloud credentials; use generic values.
- Regenerate generated documents when their source changes: `release-guard catalog > docs/AUDIT-CATALOG.md` and `release-guard tools list --format md > docs/TOOL-REGISTRY.md`.

## Pull requests

Describe the change, how it was verified (commands and results), and any effect on detection (benchmark numbers before and after). Security-relevant changes (execution, network, permissions, parsing of untrusted input) need a test that exercises the hostile case.

## Reporting vulnerabilities

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
