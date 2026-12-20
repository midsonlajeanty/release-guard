# Roadmap

Ordered by value for release decisions. Items move to IMPLEMENTATION-STATUS.md only when implemented and tested.

## 0.1 to 0.3 (released)

- End-to-end engine, 20 audits, 11 scanner adapters, 8 native checks, passive HTTP probe.
- Reports (terminal, Markdown, JSON, HTML, SARIF, JUnit), gate, remediation, verification, reviews, MCP.
- Agent integrations for Claude Code, Codex, Gemini CLI, Cursor, OpenCode.
- Fixture benchmark for six ecosystems.
- Files that scanners could not analyze are reported and prevent a clean PASS.
- Biome, govulncheck and Lizard adapters, dependency licenses through OSV-Scanner (RG-19.C3).

## 0.4: static coverage (released)

- Squawk (PostgreSQL migrations), Mago (PHP), vacuum (OpenAPI), KubeLinter and jscpd (duplication) adapters.
- Vulture (Python dead code), and with `--allow-exec` PHPStan, Clippy and cargo-deny (crate sources and versions).
- yamllint, markdownlint and lychee (local links), import cycles through Biome, and Knip with `--allow-exec`.
- mypy (Python types), PMD (Java likely bugs) and, with `--allow-exec`, the project's own ESLint.
- SpotBugs with Find Security Bugs (compiled Java classes).
- oasdiff (breaking OpenAPI changes since the last release).
- With `--allow-exec`, the project's own browser tests (Playwright), the deployment, model and migration checks of Django, the project's own mypy with its plugins, and TypeScript types (tsc).
- With `--browser`, each page is checked at a mobile and a desktop width.
- With `--auth-header-env`, active tests run behind a login: the local gate adds an Authorization or Cookie header read from the environment.
- With `--target --load-test`, a small load test of a page (k6).
- With `--release-files` and `--signer`, the Sigstore signatures of the files to publish (Cosign).
- With `--github-repo` and a token, the branch protection, reviews and signed releases of the GitHub repository (OpenSSF Scorecard).
- With `--coverage`, a coverage report from Cobertura, LCOV, JaCoCo or Go: files that no test runs.
- Manifests without a lockfile: npm, Composer and Cargo versions resolved today and checked with OSV-Scanner.
- With `--allow-exec`, Laravel route, config and view caches are built in a copy, as at deployment.
- SwiftLint for Swift: likely crashes and bugs only, with settings of ReleaseGuard.
- With `--allow-exec`, .NET projects are built in a copy and their compiler and analyzer warnings reported.
- Cppcheck for C and C++: likely memory and pointer bugs.
- dart analyze for Dart and Flutter: errors and warnings, without the analyzer plugins of the project.
- RuboCop for Ruby: likely bugs and security cops, with settings of ReleaseGuard.
- With `--image`, the packages of a container image built on this machine (Trivy).
- With `--allow-exec`, the project's own Psalm and PHP_CodeSniffer settings (PHP).
- With `--allow-exec --mutation-tests`, mutation tests: cargo-mutants (Rust) and the project's own Stryker (JavaScript, TypeScript), PIT (Java, Maven) and mutmut (Python).
- With `--allow-exec`, architecture rules declared by the project: Import Linter (Python) and Deptrac (PHP).
- Schemathesis: contract fuzzing of read operations on an authorized target, with `--fuzz-api`.
- Lighthouse with axe-core: accessibility and speed of a rendered page on an authorized target, with `--browser`.
- OWASP ZAP: passive checks of the pages linked from an authorized target, with `--crawl`.
- Vale: the writing rules the project declares in `.vale.ini`.
- Native checks: compiled files committed to git, and a missing Dependabot or Renovate configuration.

## 0.5: private projects and a stricter gate (released)

- `--private`: open-source checks (branch protection and code review on GitHub, project license, SECURITY.md) are not applicable.
- Mandatory audits in error or skipped count as missing evidence; tools disabled in a mandatory audit and replaced Semgrep defaults are reported as relaxations; heuristic signals never block on their own.
- Reviews: kind checked at record time, `reviews.json` redacted, MCP `record_review` for agents only, fingerprints outside git bound to the machine.
- A linked `.releaseguard/runs` or a forged `latest` is refused; the local proxy requires a random key when a login header is used; Semgrep rulesets are limited to registry ids.
- The release job waits for CI and the security scans.

## 0.6: depth and runtime checks

- Real-project benchmark: run on a corpus of open-source projects, triage, publish precision per rule.
- Schemathesis write operations, on a test environment the operator declares disposable.

## 0.7: architecture and incremental runs

- Incremental mode: scan only files changed since the baseline revision where the tool supports it; cache tool results by input hash.
- Resume an interrupted run.

## Later

- Windows Job Objects for process tree termination.
- Sigstore verification for tools that publish signatures.
- Signed run attestations (in-toto) for CI provenance.
- Translations of report text through translation files.
