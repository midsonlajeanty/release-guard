# Implementation status

Snapshot of 2026-12-21, after version 0.5.1. Each line states what exists and how it is verified. A directory or instruction file existing is not counted as a finished phase.

Legend: **done** (implemented and covered by automated tests), **partial** (implemented with known gaps), **planned** (not implemented).

## End-to-end path

Discovery, audit selection, real scanners, evidence, normalization, report and gate work end to end. Verified by:
- `internal/cli/cli_test.go`: `init`, `policy validate`, `audit` (JSON), SARIF, JUnit, HTML, `fix-plan`, `findings`, `record` (accepted and forged reviews), re-audit with attestation, `verify` after a fix, exit codes, MCP handshake.
- `internal/benchmark`: six fixtures, every scanner installed. Offline: 101/101 planted flaws detected, 0/29 clean probes flagged. With network metadata: 109/109, 0/29.
- Self-audit of this repository (`releaseguard audit --github-repo midsonlajeanty/releaseguard`, standard profile, 2026-12-20): READY WITH CONDITIONS, score 87, coverage 60% without agent reviews (80% with the reviews of the previous revision), confidence medium. The only condition is the paths excluded on purpose (`fixtures/`, `bin/`, `dist/`).

## Components

| Component | Status | Evidence |
|---|---|---|
| Core engine (plan, worker pool, timeouts, cancellation, partial runs) | done | engine and CLI tests |
| Project discovery | done | `discovery_test.go`, fixtures' expected discovery |
| Audit registry (RG-01 to RG-20, 124 controls) | done | `catalog_test.go` |
| Tool registry and adapters (60 external, 10 native, 1 active probe) | done | `external_test.go` and `unanalyzed_test.go` run the scanners for real; OSV-Scanner, its license mode and govulncheck through the networked benchmark |
| Files a scanner could not analyze: reported, control WARNING, gate condition | done | `unanalyzed_test.go` runs nineteen scanners on broken files; engine and policy tests |
| Verified tool installation | done | `toolman_test.go`; manual install of actionlint, Hadolint, ShellCheck with checksum verification |
| Policy engine and gate | done | `policy_test.go` |
| Evidence store with redaction and hashes | done | engine tests, redact tests |
| Normalization and deduplication with preserved occurrences | done | `engine_test.go` |
| Exceptions with owner, justification, expiry | done | config and engine tests |
| Baseline and new findings | done | `engine_test.go` |
| Scoring, coverage, confidence | done | engine tests; formula in ARCHITECTURE.md |
| Reports: terminal, Markdown, JSON, HTML, SARIF 2.1.0, JUnit | done | CLI test validates JSON, SARIF structure, JUnit XML, HTML CSP |
| SBOM (`releaseguard sbom`) | partial | delegates to OSV-Scanner CycloneDX 1.5 or SPDX 2.3; not covered by an automated test |
| Remediation plan and verification | done | CLI test |
| Agent reviews (attestations, review findings, heuristic triage), bound to revision | done | engine and CLI tests |
| MCP server (stdio, typed tools) | done | CLI test (initialize, tools/list, refusal of unknown tools and arguments, discover call) |
| Active testing scope gate, passive probe, contract fuzzing, browser checks and crawl | done | `fuzz_test.go`, `page_test.go` and `crawl_test.go` run Schemathesis, Lighthouse and OWASP ZAP against local servers; `pentest_test.go` with `httptest` (budget, methods, findings, no exfiltration) and scope table |
| Playwright (`--allow-exec`) | done | `unanalyzed_test.go` reads a recorded report: failed, unstable and skipped tests, missing browsers and reference images |
| k6 (`--target --load-test`) | done | `load_test.go` runs it on a local server: healthy, slow, failing and private pages, and the request limit |
| Dependencies without a lockfile | done | `resolve_test.go` (stand-in npm; real npm and Composer with `RG_TEST_NETWORK=1`); a Cargo crate with a hostile `.cargo/config.toml` resolved from crates.io and flagged RUSTSEC-2021-0003 |
| Laravel caches | done | `unanalyzed_test.go` uses a stand-in artisan with the real `php -l`; on a fresh Laravel 13 app it finds a duplicate route name, a closure in config and two broken templates, and nothing once they are removed |
| SwiftLint | done | `unanalyzed_test.go` checks that the settings of the project are ignored; verified install tried on Linux; same 78 findings as a direct run on Alamofire. Not installed in CI, so its test is skipped there |
| dotnet build | done | `unanalyzed_test.go` builds a copy with the real SDK and checks that nothing is written in the project |
| Cppcheck | done | `unanalyzed_test.go` runs it on planted bugs and a broken file; same findings as a direct run on cJSON, two of them merged as same line and CWE. Not installed by mise, so skipped in CI |
| dart analyze | done | `unanalyzed_test.go` runs it and checks that analyzer plugins and unresolved packages are left out; same findings as a direct run on dart-lang/core args |
| RuboCop | done | `unanalyzed_test.go` runs it and checks that a hostile .rubocop.yml is ignored; same 173 findings as a direct run on Sinatra |
| Container images (`--image`) | done | `image_test.go` reads a report Trivy wrote for an Alpine 3.18.0 image; run on a real local image |
| Coverage reports (`--coverage`) | done | `coverage_test.go` reads the four formats; figures checked against coverage.py, go tool cover and JaCoCo |
| OpenSSF Scorecard (`--github-repo`) | partial | `scorecard_test.go` reads a report published by OpenSSF through a stand-in; not yet run against GitHub with a real token |
| Cosign (`--release-files`, `--signer`) | done | `cosign_test.go` runs it without network on the signed checksums of SOPS 3.13.3: right and wrong signer, changed list, changed file, unsigned file |
| tsc (`--allow-exec`) | done | `unanalyzed_test.go` reads messages recorded from TypeScript 7.0.2; broken settings are reported |
| mypy with the project settings (`--allow-exec`) | done | `unanalyzed_test.go` installs mypy and django-stubs; a plugin that does not load is reported |
| Django checks (`--allow-exec`) | done | `unanalyzed_test.go` installs Django and checks production settings, a model warning and a missing migration |
| mutmut (`--allow-exec --mutation-tests`) | done | `unanalyzed_test.go` reads recorded results through a stand-in for mutmut |
| PIT (`--allow-exec --mutation-tests`) | done for Maven | `unanalyzed_test.go` reads a recorded report through a stand-in for Maven |
| cargo-mutants and Stryker (`--allow-exec --mutation-tests`) | done | `unanalyzed_test.go` runs cargo-mutants on a small crate and Stryker through a recorded report, and checks both refuse to run without their own permission |
| Test suite execution (`--allow-exec`) | done | `native_test.go` runs a failing Go test suite |
| PHPStan, Clippy, cargo-deny, Knip, ESLint, Import Linter, Deptrac, Psalm and PHP_CodeSniffer (`--allow-exec`) | done | `unanalyzed_test.go` runs them on small projects (Deptrac, Psalm and PHP_CodeSniffer through recorded reports) and checks they refuse to run without permission; the benchmark does not grant it |
| Offline vulnerability database (`tools update-db`) | done | benchmark offline run uses the cache for Go |
| Private projects (`--private`) | done | engine plan test (open-source controls not applicable), native repository test, Scorecard stand-in asked for Signed-Releases only, `verify` refusing a different setting |
| Reviews sealed with the machine key | done | `revision_test.go`: a shipped or committed unsealed review is ignored, one recorded here counts and stays valid across commits that change only `.releaseguard/`, and a crafted revision cannot reach git as an option |
| Runs sealed with the machine key | done | `cli_test.go`: `gate` refuses a run sealed on another machine or made for another revision |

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
| `ci.yml` (lint, cross-platform build and short tests, integration with real scanners, benchmark, self-audit) | run on GitHub, green on pull request #7 |
| `security.yml` (Semgrep CE, Gitleaks, OSV-Scanner, zizmor) | run on GitHub, green on pull request #7 |
| `release-please.yml` runs CI and the security scans, then the reusable `release.yml` (GoReleaser, checksums signed with keyless Cosign, SBOM) | run for v0.5.0; archives, checksums, Cosign signature and `go install` verified on Linux amd64 |
| Dependabot, lefthook hooks | written |
| Composite GitHub Action, GitLab and Jenkins templates | written; the action is not yet exercised in a workflow |

## Open items and known gaps

- Repository location and module path: `github.com/midsonlajeanty/releaseguard`. The source repository is public and releases are published on GitHub since v0.2.0; no package registry or marketplace listing has been published.
- Without a committed lockfile, JavaScript, PHP and Rust dependencies are checked at the versions resolved today (RG-04.C13), which may differ from the deployed ones.
- RG-12 and RG-13 rely on contextual reviews only; RG-01 and RG-15 add tool checks only for some stacks or with `--allow-exec` or `--target`.
- Windows: child processes of a timed-out scanner may survive.
- Trivy Sigstore signatures are not verified by `tools install`; ShellCheck checksums were computed by the maintainers because upstream publishes none.
- An audit shows PASS when the controls that ran passed even if others were not executed; the `controls n/m` column and coverage show the gap.
- `audit` without `--gate` or `--ci` exits 0 whatever the decision; use `--gate` or `releaseguard gate` in pipelines.
- Fixtures are synthetic. Precision on real projects has not been measured.
