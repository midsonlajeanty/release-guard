# Roadmap

Ordered by value for release decisions. Items move to IMPLEMENTATION-STATUS.md only when implemented and tested.

## 0.1 (current, unpublished)

- End-to-end engine, 20 audits, 11 scanner adapters, 8 native checks, passive HTTP probe.
- Reports (terminal, Markdown, JSON, HTML, SARIF, JUnit), gate, remediation, verification, reviews, MCP.
- Agent integrations for Claude Code, Codex, Gemini CLI, Cursor, OpenCode.
- Fixture benchmark for six ecosystems.

## 0.2: depth where decisions need it

- Dependency checks without lockfiles: resolve manifests for npm, Composer and Cargo (or require and generate a lockfile in a sandbox).
- govulncheck (reachability for Go), cargo-deny (licenses and sources), OpenSSF Scorecard (opt-in, token).
- License policy for dependencies (RG-19.C3) from SBOM data.
- ESLint (with `--allow-exec`, configs execute code) or Biome, PHPStan, Clippy adapters.
- Real-project benchmark: run on a corpus of open-source projects, triage, publish precision per rule.

## 0.3: rendered and runtime checks

- OWASP ZAP baseline for RG-08, under the same scope gate and request budget.
- Playwright with axe-core for RG-14, Lighthouse for RG-15 on authorized URLs.
- Schemathesis for RG-07 contract testing on authorized environments.
- Coverage import (LCOV, Cobertura, Go cover profiles) for RG-10.

## 0.4: architecture and incremental runs

- Rule-based architecture checks for RG-01 when the project declares boundaries (dependency-cruiser, Import Linter, Deptrac, ArchUnit).
- Incremental mode: scan only files changed since the baseline revision where the tool supports it; cache tool results by input hash.
- Resume an interrupted run.

## Later

- Windows Job Objects for process tree termination.
- Sigstore verification for tools that publish signatures.
- Signed run attestations (in-toto) for CI provenance.
- Translations of report text through translation files.
