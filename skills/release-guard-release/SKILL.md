---
name: release-guard-release
description: Runs the Release Guard production go/no-go gate on the full project with the production profile, completes the required contextual reviews, and writes release notes that state the decision and its limits. Use when the user asks whether a project can ship, for a production readiness or go/no-go decision, or for a release gate before tagging or deploying.
---

# Release Guard production gate

Follow the principles of the `release-guard` skill. The decision comes from
the gate. You report it with its limits; you never upgrade it.

## 1. Full run with the production profile

```sh
release-guard doctor
release-guard plan --profile production
release-guard audit --all --profile production --no-color
release-guard gate --format json
```

- A release decision needs every applicable audit. A narrow selection that
  leaves out mandatory audits is INCONCLUSIVE (BLOCKED under production).
- The production profile blocks on open critical or high findings and on
  missing mandatory evidence, requires 75 overall score and 60% coverage,
  and requires agent reviews in mandatory audits (security, dependencies,
  quality, ai-integrity, testing, auth, api, infrastructure, observability,
  documentation). Check with `release-guard policy show production`.
- Missing scanners leave mandatory controls NOT_EXECUTED, which blocks. Offer
  `release-guard tools install <tool>`; never install with sudo.
- `--allow-exec` runs project code (test suite for RG-09.C1, PHPStan, Clippy,
  cargo-deny, Knip, ESLint, Import Linter, Deptrac, Psalm, PHP_CodeSniffer, Playwright, Django checks, the mypy of the project, tsc, .NET builds, Laravel caches): only with the user's explicit consent.
  `--mutation-tests` adds cargo-mutants, Stryker, PIT and mutmut, which take long: same rule.
- Use `--gate` (and `--strict` if the user wants conditions to fail) when the
  exit code matters, for example in CI.

## 2. Required reviews

List agent controls that are NOT_EXECUTED in mandatory audits:

```sh
release-guard gate --format json      # reasons with rule mandatory_controls
```

Review them with the specialized skills (`release-guard-security`,
`release-guard-architecture`, `release-guard-performance`) and
`references/audit-catalog-guide.md` of the `release-guard` skill. Record each
review, then re-run the same full audit so attestations count. Reviews apply
only to the exact revision they were recorded on (commit plus uncommitted
changes): any later edit or commit means review again.

Do not record PASS to unblock a release. A control you could not fully
examine is INCONCLUSIVE.

## 3. Decision

| Decision | Meaning for the release |
|---|---|
| READY | Every policy criterion met for this revision and scope. Not a guarantee. |
| READY_WITH_CONDITIONS | Ship only if the owner fixes or accepts each listed condition. |
| INCONCLUSIVE | Not enough evidence to decide. Not a pass. |
| BLOCKED | Do not ship. |

Risk acceptance belongs to the owner, through `exceptions` in
`release-guard.yaml` with justification and owner. Accepted high or critical
risks remain conditions in the gate. Never add exceptions yourself.

## 4. Release notes

Write them in the final answer (not in the repository unless asked):

```markdown
## Release readiness: <DECISION> (production policy)

- Revision: <revision>, run <run id>, evaluated <gate.evaluated_at>
- Score <overall>/100, coverage <n>%, confidence <c>
- Blockers: <reasons with outcome BLOCKED>
- Conditions: <gate.conditions, including accepted risks>
- Reviews: <control, state, reviewer> recorded for this revision
- Not executed: <controls and audits NOT_EXECUTED, missing tools>
- Not covered by this decision: dynamic testing (unless pentest ran on an
  authorized target), load testing, real-user usability, manual
  accessibility checks, anything outside <root>
- Limits: <gate.limits verbatim>
```

Always include the limits line from the gate, including "A READY decision is
not a guarantee that the software is free of vulnerabilities or defects."

## 5. After fixes

Use the `release-guard-verify` skill, then re-run step 1. A decision applies
only to the revision it was evaluated on.
