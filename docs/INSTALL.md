# Install

## The CLI

With Go 1.25 or later:

```sh
go install github.com/midsonlajeanty/releaseguard/cmd/releaseguard@latest
releaseguard doctor
```

Without Go, download a binary from the [releases page](https://github.com/midsonlajeanty/releaseguard/releases). `releaseguard doctor` lists the missing scanners and how to install them; `releaseguard tools install <tool>` installs a verified build.

To upgrade, run `go install` again (`@vX.Y.Z` for a given version) or replace the binary.

### Verify a download

Each release ships `checksums.txt` and its Sigstore signature, made by the release workflow on `main`:

```sh
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity 'https://github.com/midsonlajeanty/releaseguard/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Releases 0.4.2 to 0.4.x were signed before the repository was renamed: use `https://github.com/midsonlajeanty/release-guard/.github/workflows/release.yml@refs/heads/main` as the identity for them.

## Agent plugins

The plugins call `releaseguard`, so install the CLI first.

| Agent | Install |
|---|---|
| Claude Code | `claude plugin marketplace add midsonlajeanty/releaseguard`, then `claude plugin install releaseguard@releaseguard`, then run `/releaseguard:audit` |
| Codex | `codex plugin marketplace add midsonlajeanty/releaseguard`, then `codex plugin add releaseguard@releaseguard` |
| Cursor | `git clone https://github.com/midsonlajeanty/releaseguard ~/.cursor/plugins/local/releaseguard`, then **Developer: Reload Window** |
| Gemini CLI | `gemini extensions install https://github.com/midsonlajeanty/releaseguard` |
| Any MCP client | Run `releaseguard mcp` (stdio) |

In Codex, Cursor and Gemini, ask: "Audit this project with ReleaseGuard".

## CI

GitHub Actions, pinned to a commit:

```yaml
- uses: midsonlajeanty/releaseguard@<commit-sha>
  with:
    profile: standard
```

Templates for [GitLab CI](https://github.com/midsonlajeanty/releaseguard/blob/main/ci/gitlab/releaseguard.gitlab-ci.yml) and [Jenkins](https://github.com/midsonlajeanty/releaseguard/blob/main/ci/jenkins/Jenkinsfile).

