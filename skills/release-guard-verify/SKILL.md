---
name: release-guard-verify
description: Verifies with Release Guard that fixes actually resolved earlier findings, by re-running the baseline run's audits and comparing findings, and re-reviewing findings that came from contextual reviews. Use after code changes meant to fix Release Guard findings, when the user asks whether a fix worked, or before closing remediation work.
---

# Release Guard fix verification

Follow the principles of the `release-guard` skill. A fix is verified only
when Release Guard says so; your reading of the diff is not verification.

## 1. Remediation flow

1. `release-guard fix-plan --format md` (or `--format json`) on the baseline
   run lists prioritized tasks and the reviews still needed.
2. The owner approves which tasks to apply. An auditor agent does not modify
   code; a coding agent applies only approved tasks.
3. Commit the fixes when the owner agrees. Reviews are bound to the exact
   revision, so review findings need a new review after the fix.
4. Run verification.

## 2. Verify

```sh
release-guard verify --run <baseline-run-id> --no-color
release-guard verify --run <baseline-run-id> --format json
```

- `--run` defaults to `latest`. Pass the baseline run id explicitly when other
  audits ran since then; `cat .release-guard/latest` before fixing gives it.
- Verify re-runs the baseline's audit selection with the baseline's profile
  (override with `--profile`) and writes
  `.release-guard/runs/<new-id>/verification.json`.
- Do not use `--dry-run` with verify: it is not honored and the run executes.
- Exit code 1 means findings are still open or new blocking findings
  appeared. Exit 0 is not a release decision by itself.

## 3. Read the verification

Fields: `verified`, `still_open`, `unverified`, `new`, `new_blocking`,
`decision`, `same_revision`, `outcomes[]` (`id`, `title`, `severity`,
`location`, `status`, `reason`).

| Outcome status | Meaning | Action |
|---|---|---|
| `verified` | The tool that reported it ran successfully and no longer reports it | Count as fixed |
| `still_open` | Still reported | Fix not effective or incomplete |
| `unverified` | Tool did not run, or the finding came from a review | Install the tool, or re-review |
| `new` | Absent from the baseline | Possibly introduced by the fix |

`same_revision: true` means nothing was committed between runs. Tool findings
still verify against the working tree, but review findings and attestations
from the old commit keep applying: commit, then re-review.

## 4. Review findings

Findings with `kind: review` close only through a new review on the new
revision:

1. Re-read the code at each finding's location.
2. Record a review for the same control with the new state (PASS only if the
   whole scope was re-examined), with evidence:

```json
{
  "reviewer": "agent:application-security-auditor",
  "controls": [
    {"id": "RG-05.C5", "state": "PASS", "summary": "Re-examined all SQL in app/ after the fix; every query is parameterized.", "evidence": ["app/users.py:18-24"]}
  ]
}
```

```sh
release-guard record .release-guard/review-verify.json
release-guard verify --run <baseline-run-id> --no-color
```

## 5. Report

- Counts: verified, still open, unverified, new, new blocking.
- Each still open or new finding with id, severity and location.
- Unverified findings and why (tool missing, review needed).
- The new run's decision with coverage and NOT_EXECUTED controls, using the
  template of the `release-guard` skill.

Never mark a finding fixed because the diff looks right. Never edit
`release-guard.yaml` exceptions to make verification pass.
