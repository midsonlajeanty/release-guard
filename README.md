# Release Guard

[![CI](https://github.com/midsonlajeanty/release-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/midsonlajeanty/release-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/midsonlajeanty/release-guard)](https://github.com/midsonlajeanty/release-guard/releases)
[![License](https://img.shields.io/github/license/midsonlajeanty/release-guard)](LICENSE)

Can this revision ship? Release Guard runs real open-source scanners on your project, scores the result and returns a decision with its evidence: `READY`, `READY WITH CONDITIONS`, `BLOCKED` or `INCONCLUSIVE`.

It works as a CLI, in CI, and as a plugin for coding agents.

```
$ release-guard audit
Decision   BLOCKED
Score      77/100  (security 52, quality 83)
Coverage   49% of applicable controls executed, confidence medium
Findings   3 critical, 22 high, 24 medium, 11 low, 4 info (open)
```

`READY` is not a guarantee. Every report lists what was not checked.

## Install

### 1. The CLI

The plugins need `release-guard` on your `PATH`.

```sh
go install github.com/midsonlajeanty/release-guard/cmd/release-guard@latest
release-guard doctor
```

`go install` needs Go 1.25 or later. Without Go, download a binary from the [releases page](https://github.com/midsonlajeanty/release-guard/releases). `doctor` lists missing scanners and how to install them. To upgrade, run `go install` again (`@vX.Y.Z` for a given version) or replace the binary.

Check a downloaded archive against `checksums.txt`, and, for releases after 0.4.1, the checksums against their Sigstore signature:

```sh
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/midsonlajeanty/release-guard/.github/workflows/release.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### 2. Your agent

**Claude Code**

```sh
claude plugin marketplace add midsonlajeanty/release-guard
claude plugin install release-guard@release-guard
```

Then run `/release-guard:audit`.

**Codex**

```sh
codex plugin marketplace add midsonlajeanty/release-guard
codex plugin add release-guard@release-guard
```

**Cursor**

```sh
git clone https://github.com/midsonlajeanty/release-guard ~/.cursor/plugins/local/release-guard
```

Then run **Developer: Reload Window**.

**Gemini CLI**

```sh
gemini extensions install https://github.com/midsonlajeanty/release-guard
```

**Any other MCP client**: use the command `release-guard mcp` (stdio).

In Codex, Cursor and Gemini, ask: "Audit this project with Release Guard".

## Use the CLI

```sh
release-guard audit                       # every applicable audit
release-guard audit security dependencies # only these
release-guard findings --severity high
release-guard fix-plan                    # what to fix first
release-guard verify                      # confirm the fixes
release-guard audit --gate                # exit code follows the decision
```

By default, scanners may send package names and versions to vulnerability databases, never source code. `--offline` blocks all network access. Project code runs only with `--allow-exec`.

## CI

```yaml
- uses: midsonlajeanty/release-guard@<commit-sha>
  with:
    profile: standard
```

Templates: [GitLab CI](ci/gitlab/release-guard.gitlab-ci.yml), [Jenkins](ci/jenkins/Jenkinsfile).

## Learn more

- [Usage reference](docs/USAGE.md): commands, exit codes, configuration, permissions
- [Audit catalog](docs/AUDIT-CATALOG.md) and [supported stacks](docs/SUPPORT-MATRIX.md)
- [Implementation status](docs/IMPLEMENTATION-STATUS.md): what is tested and what is not
- [Changelog](CHANGELOG.md)

## Contributing

Report a bug or suggest an idea in the [issues](https://github.com/midsonlajeanty/release-guard/issues/new/choose), or read the [contributing guide](CONTRIBUTING.md) to send a change. Report vulnerabilities privately, as described in the [security policy](SECURITY.md).

If Release Guard helps you, you can [support its development](https://buymeacoffee.com/midsonlajeanty).

## License

[Apache License 2.0](LICENSE). Copyright 2026 Louis Midson Lajeanty.
