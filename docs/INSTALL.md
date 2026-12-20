# Install

## The CLI

With Go 1.25 or later:

```sh
go install github.com/midsonlajeanty/release-guard/cmd/release-guard@latest
release-guard doctor
```

Without Go, download a binary from the [releases page](https://github.com/midsonlajeanty/release-guard/releases). `release-guard doctor` lists the missing scanners and how to install them; `release-guard tools install <tool>` installs a verified build.

To upgrade, run `go install` again (`@vX.Y.Z` for a given version) or replace the binary.

### Verify a download

Each release ships `checksums.txt` and, since 0.4.2, its Sigstore signature:

```sh
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/midsonlajeanty/release-guard/.github/workflows/release.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Agent plugins

The plugins call `release-guard`, so install the CLI first.

| Agent | Install |
|---|---|
| Claude Code | `claude plugin marketplace add midsonlajeanty/release-guard`, then `claude plugin install release-guard@release-guard`, then run `/release-guard:audit` |
| Codex | `codex plugin marketplace add midsonlajeanty/release-guard`, then `codex plugin add release-guard@release-guard` |
| Cursor | `git clone https://github.com/midsonlajeanty/release-guard ~/.cursor/plugins/local/release-guard`, then **Developer: Reload Window** |
| Gemini CLI | `gemini extensions install https://github.com/midsonlajeanty/release-guard` |
| Any MCP client | Run `release-guard mcp` (stdio) |

In Codex, Cursor and Gemini, ask: "Audit this project with Release Guard".

## CI

GitHub Actions, pinned to a commit:

```yaml
- uses: midsonlajeanty/release-guard@<commit-sha>
  with:
    profile: standard
```

Templates for [GitLab CI](../ci/gitlab/release-guard.gitlab-ci.yml) and [Jenkins](../ci/jenkins/Jenkinsfile).
