# Contributing

Thank you for helping. Bug reports, documentation, tests and features are all welcome. ReleaseGuard is a security tool: correct and honest results matter more than features.

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting bugs

Open an [issue](https://github.com/midsonlajeanty/releaseguard/issues/new/choose) with the exact command, its output and `releaseguard version`. For a wrong finding, add the rule id and a minimal file that reproduces it.

For vulnerabilities, follow [SECURITY.md](SECURITY.md) and never open a public issue.

## Setup

Requires [mise](https://mise.jdx.dev), which installs the pinned Go and scanners.

```sh
git clone https://github.com/midsonlajeanty/releaseguard.git
cd releaseguard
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
- Regenerate generated documents when their source changes: `releaseguard catalog > docs/AUDIT-CATALOG.md` and `releaseguard tools list --format md > docs/TOOL-REGISTRY.md`.
- Documentation pages live in `docs/` and are listed in `mkdocs.yml`. Preview the site with `zensical serve` and check it with `zensical build --strict`.

## Pull requests

`main` is protected: changes land through pull requests, and lint, the three test jobs, integration, package, self-audit, semgrep, gitleaks, osv-scanner and zizmor must pass on a branch that is up to date with `main`. The release pull request is opened by release-please with `GITHUB_TOKEN`, which starts no workflow, so it gets no checks and an administrator merges it (admins are not held to the protection). Merging it creates a draft release; CI and the security scans run again on `main`, and only when both pass does the release job build, sign and publish the release, which also creates the tag. A failed check leaves only a draft with no tag: fix `main` and run the release job again for that tag and commit, or delete the draft and let the next release pull request carry the fix.

Describe the change, how it was verified (commands and results), and any effect on detection (benchmark numbers before and after). Security-relevant changes (execution, network, permissions, parsing of untrusted input) need a test that exercises the hostile case.
