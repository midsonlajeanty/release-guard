# Architecture

Release Guard is one Go binary. The engine is deterministic: the same revision, configuration, tool versions and permissions produce the same plan and the same normalized findings. AI agents sit outside the engine and talk to it through the CLI or MCP.

```
            agents (skills, commands, subagents)        CI (action, GitLab, Jenkins)
                       |   CLI / MCP (typed operations only)   |
                       v                                       v
   +-------------------------------------------------------------------------+
   | cli / mcp                                                               |
   |   permissions from flags + operator settings (never from the repo)      |
   +-------------------------------------------------------------------------+
   | engine                                                                  |
   |  discovery -> catalog applicability -> policy profile -> plan           |
   |  -> tool execution (worker pool, timeouts, cancellation)                |
   |  -> evidence store (redacted tool output, sha256)                       |
   |  -> normalize -> reviews -> dedupe -> exceptions -> baseline            |
   |  -> control states -> audit states -> scores -> gate -> run.json        |
   +-------------------------------------------------------------------------+
   | tools (external adapters) | native checks | active tests  | toolman     |
   +-------------------------------------------------------------------------+
   | execx: absolute paths, no shell, env allowlist, process groups, limits  |
   +-------------------------------------------------------------------------+
```

## Packages

| Package | Responsibility |
|---|---|
| `cmd/release-guard` | Entry point; cancels the context on SIGINT and SIGTERM |
| `internal/cli` | Commands, flags, exit codes, report files |
| `internal/mcp` | JSON-RPC 2.0 over stdio, nine typed tools, unknown arguments refused |
| `internal/model` | Versioned data model (`SchemaVersion`): findings, evidence, executions, controls, audits, scores, gate, run |
| `internal/discovery` | Walks the tree without following symlinks, detects languages, manifests, lockfiles, frameworks, CI, IaC, OpenAPI, tests, traits; glob exclusions |
| `internal/catalog` | Embedded audit catalog (`data/audits.yaml`), validation, applicability conditions |
| `internal/config` | `release-guard.yaml` (strict YAML, size limit, validation, hash) and operator settings |
| `internal/policy` | Profiles, repository adjustments recorded as relaxations, gate evaluation and decision limits |
| `internal/engine` | Plan, execution, evidence, normalization, deduplication, reviews, exceptions, baseline, scoring, run store |
| `internal/tools` | Adapter interface, registry, version probing, external scanner adapters, bundled Semgrep rules, planned tools |
| `internal/native` | Built-in deterministic checks (integrity heuristics, supply chain hygiene, configuration, documentation, tests inventory, observability, static accessibility, test suite execution) |
| `internal/pentest` | Scope validation, the local request gate and the adapters that send traffic to authorized targets: passive probe, OWASP ZAP, Schemathesis, Lighthouse, k6. Registered in `internal/engine/plan.go` next to `tools.External()` |
| `internal/toolman` | Verified tool installation: pinned versions, SHA-256, single-member extraction |
| `internal/remediation` | Remediation plan and fix verification |
| `internal/report` | Terminal, Markdown, JSON, HTML, SARIF 2.1.0, JUnit |
| `internal/redact` | Secret redaction for evidence and snippets |
| `internal/execx` | Process execution primitives |
| `internal/gitx` | The only way to run git: fsmonitor, hooks and repository filter drivers turned off |
| `internal/benchmark` | Fixture benchmark (recall on planted flaws, false positives on clean probes) |
| `internal/manifests` | Tests that keep the plugin manifests consistent (test only) |

## Pipeline

1. **Discovery** builds a `ProjectProfile`: languages with file counts, components (one per manifest, with ecosystem, lockfiles, package manager, frameworks, dependencies), traits such as `backend`, `web-ui`, `api`, `containers`, `kubernetes`, `github-actions`, `tests`, `monorepo`, and file groups used by adapters.
2. **Applicability**: each audit and control declares `applies_when` conditions (traits or `lang:X`). Non-applicable items are kept in the plan as `NOT_APPLICABLE` with the reason.
3. **Selection and policy**: the profile and `release-guard.yaml` decide which audits run and which are mandatory. Unselected audits stay in the run as `SKIPPED`.
4. **Authorization**: controls marked `active` need `--target` plus confirmation; controls marked `exec_project` need `--allow-exec`. Otherwise they are `SKIPPED` with the flag to pass.
5. **Tool resolution**: each needed tool is looked up in the managed tools directory, then `PATH`, and its version probed. Missing tools make their controls `NOT_EXECUTED` with an install hint.
6. **Execution**: a worker pool (default 4) runs adapters with per-tool timeouts, panic recovery and context cancellation. Each adapter returns raw output and `RawFinding` values. Raw output is redacted, hashed and stored as evidence.
7. **Normalization**: paths become relative and slash separated, excluded paths are dropped, findings are routed to a control (adapter hint, `rg_control` metadata in bundled rules, CWE mapping, then a per-tool default), snippets are read from disk and redacted, fingerprints computed.
8. **Reviews** recorded for the same revision are applied: attestations on agent or manual controls, review findings and heuristic triage. `record` checks the kind against the reviewer and redacts the text before writing `reviews.json`.
9. **Deduplication** merges findings on the same file when they share a topic, or the same line with a shared CWE, or the same line within the same merge class. Merged findings keep every original occurrence; nothing is dropped silently.
10. **Exceptions** from configuration mark matching findings `accepted_risk` until their expiry date. A merged finding needs an exception for each of its rules, or one that names its fingerprint.
11. **Baseline**: with `--baseline`, findings absent from the baseline run are marked new.
12. **States**: control state from tool status and findings (`FAIL` for an open non-heuristic finding of medium or higher, `WARNING` for low or heuristic, `PASS` when the tool ran cleanly, `ERROR`, `NOT_EXECUTED`, `SKIPPED`). Audit state aggregates its controls and says when it is partial.
13. **Scores**: per audit `100 * exp(-penalty / 80)` with penalties critical 40, high 20, medium 7, low 2 (heuristic and low confidence halve the penalty, minor penalties capped at 20). Domain score is the mean of its audits that executed at least one control; the overall score is the weighted mean of domains with a score. Coverage is executed controls over applicable controls of selected audits.
14. **Gate**: see below.
15. **Store**: `run.json` is written atomically under `.release-guard/runs/<id>/`, `latest` points to it, and the directory ignores itself in git except for `reviews.json`. A `.release-guard` or `.release-guard/runs` that is a link, and a `latest` that does not hold a run id, are refused.

## Gate evaluation

Reasons are collected, then the strongest wins: `BLOCKED` > `INCONCLUSIVE` > `READY_WITH_CONDITIONS` > `READY`.

- `BLOCKED`: open non-heuristic findings above the profile's blocking thresholds.
- `INCONCLUSIVE` (or `BLOCKED` under profiles that treat missing mandatory evidence as blocking): mandatory controls or whole mandatory audits not executed, skipped or in error (with `gate --profile`, also mandatory audits the stored run left out), coverage below the profile minimum, no score at all, a discovery that stopped at its file limit, a partial (interrupted) run.
- `READY_WITH_CONDITIONS`: findings above the warning thresholds, score below the minimum, open heuristic signals (which never block on their own), controls whose tool failed outside mandatory audits, files a scanner could not analyze, high or critical accepted risks, repository relaxations of the profile.
- Every decision lists its limits: revision, scope, policy, tools that actually ran, suppression files honored, and that `READY` is not a guarantee.

A mandatory control is a tool or native control flagged `required` in a mandatory audit, or an agent control in a mandatory audit when the profile requires reviews (`comprehensive`, `production`, `high-assurance`). Manual controls never block automatically.

## Data model

`internal/model` is the contract for reports, agents and integrations. `run.json` carries `schema_version`; readers refuse an unknown major version. A finding has a stable `id` (`RGF-` + 12 hex characters of the fingerprint), rule, audit and control, related controls, severity, confidence, kind (`detected`, `heuristic`, `review`), source, tool, location, redacted snippet, evidence references, impact, references (CWE, OWASP), recommendation, resolution criteria, status, occurrences, revision and the `new` flag. Statuses: `open`, `confirmed`, `needs_review`, `in_progress`, `resolved`, `false_positive`, `accepted_risk`, `wont_fix`.

## Adding a scanner

1. Implement `tools.Adapter` (`Definition`, `Applicable`, `Run`) in `internal/tools`, running the binary through the `run` helper so execution limits apply. An adapter that sends traffic to a target goes in `internal/pentest` instead, sends every request through the scope-checked session, and is registered in `internal/engine/plan.go`.
2. Parse the tool's machine output into `RawFinding` with relative paths, severity, confidence and CWE when available; route to controls with `ControlID` or let normalization map it.
3. Reference the tool from the relevant controls in `internal/catalog/data/audits.yaml`.
4. Add the tool to the real-tool test in `internal/tools/external_test.go` and an expectation in a fixture.
5. Regenerate `docs/TOOL-REGISTRY.md` with `release-guard tools list --format md`.

Design decisions are recorded in [adr/](adr/).
