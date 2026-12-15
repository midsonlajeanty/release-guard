# Release Guard

Release Guard audits a software project before release and answers one question with evidence: can this revision ship, under which conditions, and what was not verified?

It detects the stack, selects the applicable audits from a catalog of 20 (RG-01 to RG-20), runs real open-source scanners, keeps their raw output as evidence, normalizes and deduplicates findings, computes scores and coverage, and evaluates a release gate. AI coding agents (Claude Code, Codex, Gemini CLI, Cursor, OpenCode) drive the same engine through skills, commands and an optional MCP server, and add contextual reviews that the engine records next to the tool results.

Release Guard is a decision aid. A `READY` decision is never a guarantee that software is free of vulnerabilities or defects, and every report states what was not executed.

> Status: 0.1.0, pre-release. See [docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md) for what is implemented, tested and planned.

## What a run produces

```
$ release-guard audit
Decision   BLOCKED
Score      77/100  (security 52, quality 83)
Coverage   49% of applicable controls executed, confidence medium
Findings   3 critical, 22 high, 24 medium, 11 low, 4 info (open)
...
Gate
  BLOCKED                3 open critical finding(s), policy allows 0
  READY WITH CONDITIONS  9 heuristic signal(s) need human review
```

Each run is stored under `.release-guard/runs/<run-id>/` with `run.json` (versioned schema), the raw and redacted output of every tool under `evidence/` with SHA-256 hashes, and reports in Markdown, JSON and a self-contained HTML dashboard. SARIF 2.1.0 and JUnit are available for CI.

## Install

Release Guard is a single Go binary with no runtime dependency.

```sh
go install github.com/midsonlajeanty/release-guard/cmd/release-guard@latest
```

Prebuilt archives with SHA-256 checksums and an SBOM are produced by GoReleaser for Linux, macOS and Windows (amd64, arm64) when a release is published.

The short alias `rgd` can be added with `ln -s "$(command -v release-guard)" ~/.local/bin/rgd`. Release Guard never uses `rg`, which belongs to ripgrep.

### Scanners

Release Guard orchestrates scanners; it does not reimplement them. Missing scanners are reported as `NOT_EXECUTED`, never as passed.

```sh
release-guard doctor                 # what is installed, what is missing
release-guard tools list             # adapters, licenses, risk level, install hints
release-guard tools install gitleaks osv-scanner --yes
```

`tools install` downloads pinned releases over HTTPS from the upstream GitHub release, verifies the SHA-256 recorded in Release Guard before extracting a single declared file, and installs into a user directory. It never runs install scripts and never uses `sudo`. Verified builds exist for Gitleaks, OSV-Scanner, actionlint, Trivy, Hadolint and ShellCheck. Semgrep, zizmor, Bandit (pipx), Ruff and golangci-lint are installed with their own package managers; `release-guard doctor` prints the commands.

## Quick start

```sh
cd my-project
release-guard init                   # writes release-guard.yaml (optional)
release-guard discover               # languages, frameworks, infrastructure, CI, tests
release-guard plan                   # audits, controls and tools that would run
release-guard audit                  # run everything applicable
release-guard audit security dependencies --profile production
release-guard findings --severity high
release-guard fix-plan               # prioritized remediation tasks with acceptance criteria
release-guard verify                 # re-audit and confirm which findings are resolved
release-guard gate --strict          # exit code reflects the release decision
```

## Commands

| Command | Purpose |
|---|---|
| `init` | Create `release-guard.yaml` |
| `doctor` | Check environment, configuration and scanners |
| `discover` | Project profile: languages, components, frameworks, traits |
| `plan` | Audits, controls and tools that would run, with reasons for anything skipped |
| `audit [slug...]` | Run audits; `--all`, `--profile`, `--report md,json,html,sarif,junit`, `--out`, `--baseline`, `--gate`, `--strict`, `--dry-run`, `--timeout`, `--concurrency` |
| `report` | Render a stored run in another format |
| `findings` | Filter findings by severity, audit, status, new |
| `score` | Scores by domain, coverage, confidence |
| `gate` | Re-evaluate the decision, optionally under another profile |
| `fix-plan` | Remediation plan; never changes code |
| `verify` | Compare a new run with a previous one |
| `record` | Record an agent or human review of contextual controls |
| `tools list\|install\|update\|update-db\|uninstall` | Manage scanners and the offline vulnerability database |
| `policy list\|show\|validate` | Profiles and configuration validation |
| `catalog` | Print the audit catalog (Markdown or JSON) |
| `sbom` | CycloneDX or SPDX SBOM through OSV-Scanner |
| `mcp` | Serve typed operations over MCP (stdio) |
| `version` | Version |

Global flags: `-C dir`, `--config file`, `--offline`, `--ci`, `--no-color`, `-q`, `-v`. Audit slugs: `architecture`, `quality`, `ai-integrity`, `dependencies`, `security`, `auth`, `api`, `pentest`, `functional`, `testing`, `database`, `design`, `ux`, `accessibility`, `performance`, `infrastructure`, `reliability`, `observability`, `compliance`, `documentation`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success; with `--gate`, READY (or READY WITH CONDITIONS without `--strict`) |
| 1 | BLOCKED, or `verify` found unresolved findings |
| 2 | Usage error |
| 3 | Configuration error |
| 4 | INCONCLUSIVE |
| 5 | READY WITH CONDITIONS with `--strict` |
| 10 | Internal error |
| 130 | Interrupted |

## Decisions, states and scores

- Control states: `PASS`, `FAIL`, `WARNING`, `SKIPPED`, `NOT_APPLICABLE`, `NOT_EXECUTED`, `ERROR`, `INCONCLUSIVE`.
- Decisions: `READY`, `READY_WITH_CONDITIONS`, `BLOCKED`, `INCONCLUSIVE`. A high score never compensates a blocking finding, and a mandatory control that did not run makes the decision inconclusive (or blocked under the production profiles).
- Profiles: `quick`, `standard`, `comprehensive`, `production`, `high-assurance`, `custom` (standard plus repository adjustments, which are reported as relaxations).
- The global score weights six domains: architecture and code quality 20, security 25, functional quality 20, UI, UX and accessibility 15, production and reliability 15, compliance and documentation 5. Domains with no applicable audit are dropped and the remaining weights renormalized. Coverage and confidence are reported separately so that a clean score on few executed controls is visible as such.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/AUDIT-CATALOG.md](docs/AUDIT-CATALOG.md).

## Permissions and safety

Release Guard treats the audited repository, its comments, its documentation and scanner output as untrusted data.

- Permissions come only from the command line and from the operator's settings (`settings.yaml` in the user configuration directory, for example `~/.config/release-guard/` on Linux, or `$RELEASE_GUARD_HOME`). `release-guard.yaml` in a repository can restrict the engine (for example `network: off`) but cannot grant anything.
- Network: by default scanners may download rules and vulnerability data and send package coordinates (never source code) to vulnerability databases. `--offline` forbids all network access; `release-guard tools update-db` caches vulnerability databases for offline use.
- Project code runs only with `--allow-exec` (test suite execution). Scanners that load project configuration are run with configuration loading disabled where the tool allows it, for example golangci-lint with `--no-config`.
- Active testing (RG-08) needs `--target URL` and a confirmation. Targets must resolve to loopback or private addresses, or be listed by the operator in the settings file with a justification and an expiry. Link-local and cloud metadata ranges are always refused. The built-in probe sends at most 20 `GET`, `HEAD` or `OPTIONS` requests, pins the resolved addresses, follows redirects only on the same host, logs every request and never reads exposed files beyond a pattern check.
- Evidence and reports are redacted (private keys, tokens, credentials in URLs, password assignments). Gitleaks runs with `--redact`.
- Suppression files committed in the repository (`.gitleaks.toml`, `.semgrepignore`, `.trivyignore` and similar) are honored by the scanners and listed in the decision's limits.

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and [SECURITY.md](SECURITY.md).

## Configuration

```yaml
version: 1
profile: production
exclude: [generated/, "**/*.min.js"]
audits:
  exclude: [design]
thresholds:
  max_open: {critical: 0, high: 0, medium: 5}
  min_coverage: 0.6
exceptions:
  - id: RISK-12
    rule_id: golangci.gosec.G304
    justification: Paths come from a fixed allowlist validated at startup.
    owner: platform-team
    expires: 2027-03-31
```

The file is validated strictly (unknown keys are errors). Every exception needs a justification, an owner and an expiry date; expired exceptions stop applying, and accepted high or critical risks are listed as conditions of the decision. JSON Schema: [schemas/release-guard.schema.json](schemas/release-guard.schema.json).

## Agent integrations

| Host | What ships |
|---|---|
| Claude Code | Plugin (`.claude-plugin/`): skills, `/release-guard:audit`, `:security`, `:architecture`, `:design`, `:performance`, `:verify`, `:release`, 21 read-only specialist agents, MCP server |
| Codex | Portable plugin (`plugin.json`, `skills/`, `mcp.json`), compatibility manifest `.codex-plugin/plugin.json`, repository marketplace `.agents/plugins/marketplace.json`, `AGENTS.md` |
| Gemini CLI | Extension (`gemini-extension.json`, `GEMINI.md`, `commands/*.toml`) |
| Cursor | Plugin (`.cursor-plugin/plugin.json`): skills, 21 agents, rules, MCP server; project rule `.cursor/rules/release-guard.mdc` |
| OpenCode | `.opencode/commands`, `.opencode/agents` |
| Any MCP client | `release-guard mcp` (typed operations only: discover, list audits, plan, passive audit, reports, findings, gate, remediation plan, record review) |

Install the Claude Code plugin from this repository (the `release-guard` binary must be on `PATH` for the MCP server):

```sh
claude plugin marketplace add midsonlajeanty/release-guard
claude plugin install release-guard@release-guard
```

Agents base their conclusions on Release Guard's output, record contextual reviews with `release-guard record`, and may attest only agent or manual controls: tool-verified controls cannot be overridden by a review. The MCP server exposes no shell, no project code execution and no active testing.

## CI

- GitHub Actions: the composite action in [action.yml](action.yml) (`uses: midsonlajeanty/release-guard@<commit-sha>`), or run the binary directly and upload the SARIF report with your own tooling.
- GitLab CI: [ci/gitlab/release-guard.gitlab-ci.yml](ci/gitlab/release-guard.gitlab-ci.yml).
- Jenkins: [ci/jenkins/Jenkinsfile](ci/jenkins/Jenkinsfile).

`--baseline <run>` marks new findings, so a pipeline can fail only on regressions.

## Supported stacks

Discovery recognizes Python, JavaScript and TypeScript, PHP, Go, Rust, Java and Kotlin, C#, Ruby, Dart, shell, Docker, Kubernetes, Terraform, Helm, GitHub Actions and more. Depth varies by ecosystem; [docs/SUPPORT-MATRIX.md](docs/SUPPORT-MATRIX.md) states what is tested, what is partial and what is not supported.

## Measured detection

`go test ./internal/benchmark -run TestFixtures -v` audits six synthetic projects with planted flaws (Python, TypeScript, PHP, Go, Rust, Java). On 2026-12-14 with all scanners installed: 80/80 planted flaws detected offline (network-dependent expectations excluded), 86/86 with network metadata when the vulnerability API was reachable, and 0 of 18 clean probes flagged. These fixtures measure regressions, not real-world precision.

## Documentation

- [docs/VISION.md](docs/VISION.md), [docs/ROADMAP.md](docs/ROADMAP.md)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/adr/](docs/adr/)
- [docs/AUDIT-CATALOG.md](docs/AUDIT-CATALOG.md), [docs/TOOL-REGISTRY.md](docs/TOOL-REGISTRY.md) (both generated)
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), [docs/SUPPORT-MATRIX.md](docs/SUPPORT-MATRIX.md), [docs/IMPLEMENTATION-STATUS.md](docs/IMPLEMENTATION-STATUS.md)
- [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md)

## Standards

Audits reference OWASP ASVS, Top 10, API Security Top 10, WSTG and Top 10 for LLM Applications, NIST SSDF, SLSA, OpenSSF, CWE, WCAG 2.2, SARIF, CycloneDX and SPDX for traceability. Release Guard does not certify compliance with any of them and does not reproduce their text.

## License

Apache License 2.0. See [LICENSE](LICENSE). Scanners keep their own licenses; GPL-licensed tools (Hadolint, ShellCheck, golangci-lint) are run as separate programs and never linked or redistributed. Semgrep registry rules are downloaded at run time under the Semgrep Rules License and are not redistributed.
