# Threat model

ReleaseGuard runs with the privileges of the developer or CI job that starts it, on code that may be hostile. This document lists what it protects, the threats considered and the controls in place. Residual risks are stated plainly.

## Assets

- The operator's machine and CI runner: files, credentials, network position.
- Secrets found in the audited project and in scanner output.
- The integrity of the release decision: a forged `READY` is the most damaging failure.
- Third-party systems reachable from the operator's network.

## Trust boundaries

| Source | Trust |
|---|---|
| Command-line flags, operator settings (`settings.yaml` in the user configuration directory) | Trusted: the only source of permissions |
| ReleaseGuard binary, embedded catalog and rules | Trusted (verify release checksums) |
| Scanners installed by `tools install` | Trusted after SHA-256 verification against pinned values |
| Scanners found on `PATH` | Trusted as installed by the operator; version recorded |
| Audited repository: code, comments, docs, `releaseguard.yaml`, tool configuration files | Untrusted |
| Scanner output | Untrusted data |
| Agent reviews | Untrusted input, validated and limited in scope |
| HTTP responses from active-test targets | Untrusted |

## Threats and controls

### T1. A repository grants itself permissions

A malicious `releaseguard.yaml` enables network access, project code execution or active testing.

- Permissions are built only from flags and operator settings. The repository file can set `network: off` but has no key that widens anything.
- Configuration is parsed strictly (unknown keys are errors, 1 MiB limit). `test_command` is an argument vector, run without a shell, and only with `--allow-exec`.
- Repository adjustments that loosen a profile (thresholds, coverage, excluded paths, mandatory audits left out, tools in `tools.disabled` that a mandatory audit uses, Semgrep rulesets that drop `p/default`) are applied but reported as relaxations, which turn `READY` into `READY_WITH_CONDITIONS`.
- `tools.semgrep.registry_rulesets` accepts only Semgrep registry ids (`p/<name>`, `r/<rule>`); URLs and paths are refused, so the repository cannot make Semgrep fetch or load rules from elsewhere.
- `--private`, which leaves out open-source checks, comes from the command line only; a repository cannot declare itself private, and the decision's limits say when the flag was used.
- `reports.output` must stay inside the project once symbolic links are resolved. Reports replace files atomically, so a link planted at a report path is never followed. Only `--out` can name another directory.

### T2. Code execution through scanners

Some scanners execute or load project code or configuration: build scripts, linter plugins, test runners.

- Adapters that would execute project code (`rg-test-run`, PHPStan, Clippy, cargo-deny, Knip, ESLint, Import Linter, Deptrac, Psalm, PHP_CodeSniffer, Playwright, Django manage.py, the mypy of the project, tsc, cargo-mutants, Stryker, PIT, mutmut) are marked `executes-project-code` and need `--allow-exec`; the adapter checks the permission itself as well as the planner.
- golangci-lint runs with `--no-config` (a repository config can load plugins), `GOTOOLCHAIN=local`, `GOFLAGS=-mod=readonly` so it cannot edit go.mod, and `GOPROXY=off` when offline. govulncheck uses the same environment.
- Biome runs with ReleaseGuard's own configuration, so a `biome.json` in the repository cannot load plugins or turn rules off. Lizard starts outside the repository because it reads `whitelizer.txt` from its working directory.
- Squawk, Mago, vacuum, KubeLinter and jscpd also start outside the repository with ReleaseGuard's own configuration. Mago runs with external extensions disabled, since a `mago.toml` can declare programs to load.
- mypy settings can load plugins, which are programs. mypy therefore reads a copy that holds only the Python files, with its own settings. PMD starts outside the repository with ReleaseGuard's rules. SpotBugs reads compiled classes without loading them, ignores class folders that lead outside the project, and takes its Find Security Bugs plugin only from its own folder or an absolute `PATH` entry.
- A Vale configuration can send a file through an outside converter, with a stylesheet of the repository (reproduced with `xsltproc`). Vale therefore runs with an empty `PATH` and finds no program to start. Its rule scripts have no access to files or the network. Style packages are never downloaded.
- Vulture starts outside the repository with an empty configuration. PHPStan uses ReleaseGuard's configuration, so a `phpstan.neon` cannot add bootstrap files or extensions, but it still runs the project's autoloader.
- cargo-deny runs `cargo metadata` from the manifest's directory, where `.cargo/config.toml` can replace `rustc` with any program. This was reproduced, hence `--allow-exec`. Knip runs `vite.config.*` and `webpack.config.js` whatever its own configuration says, hence the same flag. ESLint is the copy in the project's `node_modules`, run with the project's configuration: both are project code. Import Linter loads the contract classes named in the configuration (reproduced), and Deptrac is the copy in `vendor`, whose configuration can be PHP. Psalm and PHP_CodeSniffer are also the copies in `vendor`: Psalm plugins and coding standards are PHP programs. Playwright runs the browser tests of the project, which can reach any address: `--offline` does not stop them. cargo-mutants and Stryker run the tests of the project many times on changed code, hence a second flag, `--mutation-tests`. They work on a copy in a temporary directory; links in that copy lead to the real `node_modules` and neighbor folders, so a test that writes there writes to the project, as it does in a normal run. The reporters of Stryker are replaced, because its dashboard reporter sends source code to a service.
- markdownlint-cli2 runs `.markdownlint-cli2.cjs` files found next to the documents even with `--config`. It therefore reads a copy that holds only the `.md` files. Biome looks for import cycles in a copy too.
- yamllint and lychee start outside the repository with ReleaseGuard's configuration. lychee always runs with `--offline`: it never requests a link found in a document.
- oasdiff downloads `http` references. ReleaseGuard therefore gives it a copy of the document and its local files, points references to a URL at an empty file, and refuses documents that refer to a path outside the project. The previous release is read with `git cat-file`, which runs no program of the repository.
- vacuum never follows `http` references, so an OpenAPI document cannot make the auditor's machine send requests. Residual: it follows local `$ref` paths, including outside the project; only the resulting lint messages reach the evidence.
- Scanners are invoked by absolute path with argument vectors, never through a shell; arguments containing NUL bytes are refused; the inherited environment is reduced to an allowlist so tokens in the operator's environment do not reach scanners.
- A `.git` directory received in an archive can name programs that `git status` runs. ReleaseGuard turns off fsmonitor, hooks and the content filters of the repository for its own git calls, and fsmonitor and lazy fetching for the git calls of scanners.
- Each tool runs in its own process group, killed on timeout or cancellation; stdout and stderr are capped.
- Residual: scanners themselves may have vulnerabilities when parsing hostile input. Keep them updated; run ReleaseGuard in a disposable CI job for untrusted contributions.

### T3. Prompt injection against agents

Comments or documents in the repository instruct an AI agent to mark controls as passed or to run commands.

- Skills and agent instructions treat repository content and scanner output as data and tell agents to report injection attempts as findings.
- Agent reviews cannot attest tool or native controls; the review parser rejects unknown fields, absolute or parent paths, invalid states, a FAIL or WARNING control without a finding, a FAIL backed only by info findings, and a `kind` that does not match the reviewer.
- Reviews apply only to the commit and uncommitted content they were recorded for (untracked files and submodules included, files ignored by git excepted), and each attestation records its reviewer. Outside git, the tree fingerprint is salted with `machine.key` in `RELEASEGUARD_HOME`, so a `reviews.json` shipped in an archive cannot be bound in advance to the revision this machine computes. Each recorded review is also sealed with that key and counts only on the machine that recorded it, so a `reviews.json` shipped or committed in the repository attests nothing. A sealed review of a clean commit carries over to later commits that change nothing outside `.releaseguard/`; the commit ids it names are checked as full hashes and compared with git plumbing commands, so they cannot inject options or run diff helpers. Stored runs are sealed the same way (`run.seal`), and `gate` refuses a latest run without a valid seal. Ignored reviews are listed in the gate limits.
- The MCP server exposes typed operations only: no shell, no file write outside `.releaseguard/`, no `--allow-exec`, no active testing. Unknown tools and unknown arguments are refused. `record_review` accepts only `agent:` reviewers; human reviews go through the CLI.
- Residual: an agent can still record a false `PASS` for a contextual control. The report shows who attested what (`agent:` or `human:`); no profile can require that a person, not an agent, did the review.

### T4. Secret leakage

- Gitleaks runs with `--redact`; evidence files, snippets, finding titles and descriptions go through redaction (private keys, cloud and SaaS tokens, JWTs, credentials in URLs, password assignments). Recorded reviews (summaries, evidence, finding text, triage reasons) are redacted before `reviews.json` is written.
- ReleaseGuard never sends source code to external services. In `metadata` network mode, scanners may download rules and vulnerability data and send package names and versions (OSV, deps.dev, the Go vulnerability database and module proxy); `--offline` disables all of it.
- The state directory ignores itself in git, except `reviews.json`, which is redacted but names its reviewers.
- The HTTP probe checks exposed `.env` or `.git` files by pattern only and stores the request log, not the body.
- Residual: redaction is pattern based. Treat `.releaseguard/` as sensitive and do not publish raw evidence.

### T5. Tampered scanner downloads

- `tools install` accepts only HTTPS URLs on GitHub release hosts, follows at most five redirects with the same host check, verifies SHA-256 against values pinned in the source before extracting, extracts only the declared member (no path traversal), writes atomically and records the source and hash.
- No install script is executed and no elevated privilege is requested.
- Cosign trusts only the signer named on the command line: the project cannot choose it. Its public keys come from the Sigstore update service, which checks them against the keys built into Cosign. No file name, digest or signature is sent.
- Residual: pinned checksums come from upstream checksum files (or, for ShellCheck, which publishes none, from a maintainer download); an upstream compromise before pinning is not detected. Trivy also publishes Sigstore signatures that are not yet verified.

### T6. Active testing abuse

The probe is aimed at a third-party system, cloud metadata, or used to scan a network.

- Active controls need `--target` and an interactive confirmation (`--yes` in CI). A repository cannot add targets.
- Targets must be `http` or `https`, without credentials in the URL. Every resolved address must be loopback or private unless the host is listed in the operator settings with a justification and expiry. Link-local, metadata, CGNAT, unspecified and multicast ranges are refused in every case.
- Connections are pinned to the validated addresses (no DNS rebinding), redirects stay on the same host (at most three), methods are limited to `GET`, `HEAD`, `OPTIONS`, with a budget of 20 requests, 200 ms spacing and 256 KiB bodies. Every request is logged in the evidence.
- Contract fuzzing (Schemathesis) needs `--fuzz-api` on top of `--target`, and the confirmation states the number of requests. Schemathesis only knows the address of a local gate in ReleaseGuard, which sends the requests itself under the rules above, with these differences: `GET` only, at most 1000 requests, 50 ms apart, no redirect followed, answers up to 8 MiB. Schemathesis also sends methods it was not asked for and downloads `externalValue` examples (both reproduced): the gate answers 405 to the first and, set as its proxy, refuses the second. Residual: a `GET` operation that changes data is called like any other.
- Page checks (Lighthouse) need `--browser` on top of `--target`. The browser runs the scripts of the page, so its only way out is a local proxy in ReleaseGuard that reaches the origin of the target and nothing else, at most 500 requests. Other hosts, other local ports, WebRTC and the browser's own traffic are refused, and the blocked hosts are reported. On `http` targets only `GET`, `HEAD` and `OPTIONS` pass. Residual: on `https` targets the requests are encrypted, so scripts of the page can send any method to the target, and a connection counts as one request. The browser uses a temporary profile, keeps its sandbox, and is started by ReleaseGuard in its own process group so that a stop ends it.
- The crawl (OWASP ZAP) needs `--crawl` on top of `--target`. Only the spider and the passive rules of ZAP run: no attack is sent and no form is filled in. Its only way out is a local proxy in ReleaseGuard that reaches the origin of the target, at most 300 requests, 50 ms apart, and names itself `releaseguard-zap`. On `https` targets the proxy ends the TLS connection with a throwaway certificate, so these limits hold for each request, and it verifies the certificate of the target itself. ZAP runs with `-silent` (no update check, no telemetry), keeps its files in a temporary directory, and its browser extension is off because it creates a profile in the Firefox of the user (reproduced). Residual: a link that changes data is followed like any other.
- `--auth-header-env` reads the login header from the environment at run time, never from flags, config or the repository, and accepts only `Authorization` or `Cookie`. The gate adds it to requests for the target origin only, so a redirect or a script cannot carry it elsewhere, and the tools never receive it. Run files keep only the name of the variable. With it, the local proxies of Lighthouse and ZAP require a random key per run (an extra header or proxy credentials), and the TLS end of the crawl proxy stays in memory, so other local processes cannot borrow the login. A target that echoes the header in an answer could still put it in the evidence.
- The load test (k6) needs `--load-test` on top of `--target`. ReleaseGuard writes the script, never the project. Every request goes through the local gate: `GET` only, one URL, at most 600 requests. The personal settings and the usage report of k6 are off.
- Resolving manifests without a lockfile copies only `package.json` or `composer.json`, or the crate without `.cargo` and `rust-toolchain` files, so project settings cannot run a program or swap the registry; scripts and Composer plugins are off and nothing is installed.
- The Laravel check boots the application in a copy only with `--allow-exec`; its service providers run with the `.env` of the project and can reach what it names.
- dotnet builds a copy only with `--allow-exec`, as MSBuild runs targets of the project; build servers are turned off so no process stays behind.
- SwiftLint runs with settings of ReleaseGuard: the `.swiftlint.yml` files of the project are ignored, as `parent_config` and `child_config` can fetch remote files.
- dart analyze reads a copy without the `analysis_options.yaml` of the project, which can load analyzer plugins.
- RuboCop runs with settings of ReleaseGuard: the `.rubocop.yml` of the project is ignored, as its `require` entries load Ruby code.
- `--image` reads an image from the local Docker or Podman only (`--image-src docker,podman`): Trivy never pulls it from a registry. The name is checked so it cannot be read as an option or a path.
- OpenSSF Scorecard runs only with `--github-repo`. The token of `GITHUB_AUTH_TOKEN` is given to Scorecard alone, never to another tool nor written in the run. GitHub learns the name of the repository, nothing else. With `--private`, only the Signed-Releases check runs.
- Active tools are never run a second time after a failure.
- No exploitation, brute force or persistence is implemented.

### T7. Forged or misleading decisions

- A missing scanner yields `NOT_EXECUTED`, an erroring scanner `ERROR`; neither counts as a pass. Mandatory controls, or whole mandatory audits, in that state or skipped make the decision `INCONCLUSIVE` or `BLOCKED`. Heuristic signals never block on their own.
- `.releaseguard` and `.releaseguard/runs` must be real directories (a committed link is refused), and `latest` must hold a run id, so a repository cannot point reports or gates at a forged run.
- Interrupted runs are marked partial and inconclusive.
- Exceptions need a justification, an owner and an expiry; high and critical accepted risks are listed as conditions.
- Suppression files committed in the repository (`.gitleaks.toml`, `.semgrepignore`, `.trivyignore`, `.hadolint.yaml`, `zizmor.yml`, `osv-scanner.toml` and similar) are honored by scanners and listed in the decision's limits so reviewers can inspect them.
- Every decision carries its limits: revision, scope, policy, tools that ran.

### T8. Resource exhaustion

- Discovery stops at 250,000 files and does not follow symlinks; native checks read regular files up to 1 MiB and skip binaries.
- Per-tool timeouts, output caps and a global context; review files are limited to 4 MiB, MCP messages to 8 MiB, downloads to 400 MiB.

## Out of scope

- Detecting every vulnerability. ReleaseGuard aggregates scanners and heuristics; absence of findings is not proof of absence.
- Protecting against a compromised operator machine or a malicious ReleaseGuard binary.
- Certifying compliance with any standard.
