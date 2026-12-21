---
name: releaseguard-verify
description: Verifies with ReleaseGuard that fixes actually resolved earlier findings, by re-running the baseline run's audits and comparing findings, and re-reviewing findings that came from contextual reviews. Use after code changes meant to fix ReleaseGuard findings, when the user asks whether a fix worked, or before closing remediation work.
---

# ReleaseGuard fix verification

Follow the principles of the `releaseguard` skill. A fix is verified only
when ReleaseGuard says so; your reading of the diff is not verification.

## 1. Remediation flow

1. `releaseguard fix-plan --format md` (or `--format json`) on the baseline
   run lists prioritized tasks and the reviews still needed.
2. The owner approves which tasks to apply. An auditor agent does not modify
   code; a coding agent applies only approved tasks.
3. Commit the fixes when the owner agrees. Reviews are bound to the exact
   revision, so review findings need a new review after the fix.
4. Run verification.

## 2. Verify

```sh
releaseguard verify --run <baseline-run-id> --no-color
releaseguard verify --run <baseline-run-id> --format json
```

- `--run` defaults to `latest`. Pass the baseline run id explicitly when other
  audits ran since then; `cat .releaseguard/latest` before fixing gives it.
- Verify re-runs the baseline's audit selection with the baseline's profile
  (override with `--profile`) and writes
  `.releaseguard/runs/<new-id>/verification.json`.
- `--dry-run` with verify prints the plan and runs nothing.
- Exit code 1 means findings are still open or new blocking findings
  appeared. Exit 0 is not a release decision by itself.

## 3. Read the verification

Fields: `verified`, `still_open`, `unverified`, `accepted`, `new`, `new_blocking`,
`decision`, `same_revision`, `outcomes[]` (`id`, `title`, `severity`,
`location`, `status`, `reason`).

| Outcome status | Meaning | Action |
|---|---|---|
| `verified` | The tool that reported it ran successfully and no longer reports it, or a new review attests its control PASS | Count as fixed |
| `still_open` | Still reported | Fix not effective or incomplete |
| `unverified` | Tool did not run, or the finding came from a review | Install the tool, or re-review |
| `accepted` | Still detected, but now accepted as a risk or triaged as a false positive | Not a fix: report it as an owner decision |
| `new` | Absent from the baseline | Possibly introduced by the fix |

`same_revision: true` means the commit did not change. Reviews apply only when
the content is identical too, so after an uncommitted fix they no longer
apply: review again.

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
releaseguard record .releaseguard/review-verify.json
releaseguard verify --run <baseline-run-id> --no-color
```

## 5. Report

- Counts: verified, still open, unverified, accepted, new, new blocking.
- Each still open or new finding with id, severity and location.
- Unverified findings and why (tool missing, review needed).
- The new run's decision with coverage and NOT_EXECUTED controls, using the
  template of the `releaseguard` skill.

Never mark a finding fixed because the diff looks right. Never edit
`releaseguard.yaml` exceptions to make verification pass.
