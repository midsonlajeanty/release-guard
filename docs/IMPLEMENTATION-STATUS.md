# Implementation status

Snapshot of 2026-12-14, version 0.1.0 (not yet published). Each line states what exists and how it is verified. A directory or instruction file existing is not counted as a finished phase.

Legend: **done** (implemented and covered by automated tests), **partial** (implemented with known gaps), **planned** (not implemented).

## End-to-end path

Discovery, audit selection, real scanners, evidence, normalization, report and gate work end to end. Verified by:
- `internal/cli/cli_test.go`: `init`, `policy validate`, `audit` (JSON), SARIF, JUnit, HTML, `fix-plan`, `findings`, `record` (accepted and forged reviews), re-audit with attestation, `verify` after a fix, exit codes, MCP handshake.
- `internal/benchmark`: six fixtures, every scanner installed. Offline: 80/80 planted flaws detected, 0/18 clean probes flagged. With network metadata: 86/86 on a run where api.osv.dev was reachable; later runs gave 83/86 because DNS resolution of api.osv.dev failed for Go binaries in the development environment (WSL), which Release Guard reported as tool errors, not as clean results (2026-12-14).
- Self-audit of this repository (`release-guard audit`, standard profile): READY WITH CONDITIONS, score 94, coverage 46%, confidence medium. Conditions: two heuristic signals to triage and RG-04.C1 not run because OSV-Scanner could not resolve api.osv.dev in that environment. Two risks are accepted in `release-guard.yaml` with justification, owner and expiry.

## Components

| Component | Status | Evidence |
|---|---|---|
| Core engine (plan, worker pool, timeouts, cancellation, partial runs) | done | engine and CLI tests |
| Project discovery | done | `discovery_test.go`, fixtures' expected discovery |
| Audit registry (RG-01 to RG-20, 71 controls) | done | `catalog_test.go` |
| Tool registry and adapters (11 external, 8 native, 1 active probe) | done | `external_test.go` runs 9 scanners for real; OSV-Scanner and golangci-lint through the benchmark |
| Verified tool installation | done | `toolman_test.go`; manual install of actionlint, Hadolint, ShellCheck with checksum verification |
| Policy engine and gate | done | `policy_test.go` |
| Evidence store with redaction and hashes | done | engine tests, redact tests |
| Normalization and deduplication with preserved occurrences | done | `engine_test.go` |
| Exceptions with owner, justification, expiry | done | config and engine tests |
| Baseline and new findings | done | `engine_test.go` |
| Scoring, coverage, confidence | done | engine tests; formula in ARCHITECTURE.md |
| Reports: terminal, Markdown, JSON, HTML, SARIF 2.1.0, JUnit | done | CLI test validates JSON, SARIF structure, JUnit XML, HTML CSP |
| SBOM (`release-guard sbom`) | partial | delegates to OSV-Scanner CycloneDX 1.5 or SPDX 2.3; not covered by an automated test |
| Remediation plan and verification | done | CLI test |
| Agent reviews (attestations, review findings, heuristic triage), bound to revision | done | engine and CLI tests |
| MCP server (stdio, typed tools) | done | CLI test (initialize, tools/list, refusal of unknown tools and arguments, discover call) |
| Active testing scope gate and passive probe | done | `pentest_test.go` with `httptest` (budget, methods, findings, no exfiltration) and scope table |
| Test suite execution (`--allow-exec`) | done | `native_test.go` runs a failing Go test suite |
| Offline vulnerability database (`tools update-db`) | done | benchmark offline run uses the cache for Go |

## Agent integrations

| Integration | Status | Evidence |
|---|---|---|
| Skills (orchestrator and six specialized) | done | frontmatter and control IDs checked; content reviewed against the CLI |
| Claude Code plugin (7 commands, 21 agents, MCP) | done | `claude plugin validate . --strict` passes |
| Codex plugin (portable manifest, `.codex-plugin` compatibility manifest, repository marketplace) | partial | manifests checked by `internal/manifests`; not installed in Codex |
| Gemini CLI extension | partial | not installed in Gemini CLI |
| Cursor plugin (`.cursor-plugin`: skills, agents, rules, MCP) | partial | manifest checked by `internal/manifests`; not loaded in Cursor |
| OpenCode commands and agent | partial | not loaded in OpenCode |

## CI/CD

| Item | Status |
|---|---|
| `ci.yml` (lint, cross-platform build and short tests, integration with real scanners, benchmark, self-audit) | written, actionlint and zizmor clean, not yet run on GitHub |
| `security.yml` (Semgrep CE, Gitleaks, OSV-Scanner, zizmor) | written, not yet run on GitHub |
| `release-please.yml`, reusable `release.yml`, GoReleaser with checksums and SBOM | run for v0.2.0; archives, checksums and `go install` verified on Linux amd64 |
| Dependabot, lefthook hooks | written |
| Composite GitHub Action, GitLab and Jenkins templates | written; the action is not yet exercised in a workflow |

## Open items and known gaps

- Repository location and module path: `github.com/midsonlajeanty/release-guard`. The source repository is public and releases are published on GitHub since v0.2.0; no package registry or marketplace listing has been published.
- JavaScript, PHP and Rust dependency vulnerabilities need a committed lockfile.
- No adapters yet for ESLint, PHPStan, Psalm, Clippy, SpotBugs, ZAP, Schemathesis, Playwright, axe-core, Lighthouse, k6, Scorecard, govulncheck, cargo-deny (see TOOL-REGISTRY.md, planned section).
- RG-01, RG-12, RG-13, RG-15 rely on contextual reviews only.
- Windows: child processes of a timed-out scanner may survive.
- Trivy Sigstore signatures are not verified by `tools install`; ShellCheck checksums were computed by the maintainers because upstream publishes none.
- An audit shows PASS when the controls that ran passed even if others were not executed; the `controls n/m` column and coverage show the gap.
- `audit` without `--gate` or `--ci` exits 0 whatever the decision; use `--gate` or `release-guard gate` in pipelines.
- Fixtures are synthetic. Precision on real projects has not been measured.
