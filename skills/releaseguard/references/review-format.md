# Review format

`releaseguard record <file|->` (or MCP `record_review`, agent reviews only)
appends a review to `.releaseguard/reviews.json`. The next audit of the same revision applies it.

## Document

| Field | Required | Notes |
|---|---|---|
| `reviewer` | yes | `agent:<role>` for agents, for example `agent:api-security-auditor`. `human:<name>` marks a human review (kind manual); agents never use it. |
| `kind` | no | Leave it out. The CLI sets `manual` for `human:` reviewers and `agent` otherwise, and refuses a value that does not match the reviewer. |
| `controls` | no | Attestations of agent or manual controls. |
| `findings` | no | Issues found during the review. |

`revision` and `recorded_at` are filled in by the CLI. Do not set them.
Unknown fields are rejected. The file is limited to 4 MiB.

## controls[]

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Control id from the catalog, for example `RG-06.C2`. Must have method `agent` or `manual`. |
| `state` | yes | `PASS`, `FAIL`, `WARNING` or `INCONCLUSIVE`. |
| `summary` | yes | What was examined (scope) and the conclusion, in one to three sentences. Shown as the control reason in reports. |
| `evidence` | by convention | `path:line` or `path:start-end`, relative to the project root. The CLI accepts an empty list; these skills do not. |

Choosing a state:

- `PASS`: the whole scope in the summary was examined and nothing relevant was
  found. Name the scope ("all 14 route handlers in api/").
- `WARNING`: weaknesses that are not exploitable or not release blocking. Add at least one finding (enforced).
- `FAIL`: at least one confirmed problem. Add at least one finding (enforced).
- `INCONCLUSIVE`: part of the scope could not be examined or the answer
  depends on runtime or external configuration. Say what is missing.

## findings[]

| Field | Required | Notes |
|---|---|---|
| `control_id` | yes | Any catalog control, usually the reviewed one. |
| `title` | yes | Short and specific. |
| `severity` | yes | `critical`, `high`, `medium`, `low` or `info`. |
| `confidence` | yes | `high`, `medium` or `low`. The CLI only checks it is non-empty: use one of these three values. |
| `path` | no | Relative to the project root; absolute paths and `..` are rejected. |
| `line` | no | First relevant line. |
| `description` | no | What is wrong and why it matters. |
| `recommendation` | no | Concrete fix. |
| `references` | no | `[{"standard": "CWE", "id": "CWE-639"}]`; `version` optional. |

Severity guide: `critical` for remote compromise or data loss reachable
without authentication; `high` for exploitable with preconditions or broken
authorization; `medium` for defense gaps or likely defects; `low` for hygiene;
`info` for observations. Confidence `high` means you traced the code path end
to end; `medium` means likely but not fully traced; `low` means suspicion.

Review findings enter the run with `kind: review` and status `needs_review`.
They follow the gate rules for their severity.

## Revision binding

- A review is bound to the revision at record time: the git commit plus a
  fingerprint of uncommitted changes (or, outside git, a fingerprint of the
  file tree salted with a key of this machine, so reviews recorded outside
  git apply only on the machine that recorded them).
- Each review is sealed with the key of the machine that recorded it, and
  only sealed reviews apply: a `reviews.json` committed or shipped with the
  project attests nothing on another machine.
- Only reviews whose revision equals the audited revision apply. A review of
  a clean commit carries over to later commits that change nothing outside
  `.releaseguard/`; any other commit or file edit invalidates it: review
  again.
- Findings and attestations apply only to controls active in the run (the
  audit was selected and applicable).

## Pitfalls

- `RG-05.C1 is verified by tools; a review cannot attest it`: you tried to
  attest a tool or native control. Remove it. Tool results come from tools.
- A state other than the four allowed values is rejected (NOT_EXECUTED,
  SKIPPED and NOT_APPLICABLE are engine states).
- Recording does not change the run. Re-run `releaseguard audit` with the
  same selection.
- A review cannot dismiss a scanner finding (only heuristic signals can be
  triaged). Fixes are confirmed by
  `releaseguard verify`; risk acceptance is an owner decision in
  `releaseguard.yaml` `exceptions`.
- Never edit `.releaseguard/reviews.json` by hand: every audit checks the
  stored reviews of the audited revision again and stops on an invalid one.
- Write review files under `.releaseguard/` (ignored by git), for example
  `.releaseguard/review-security.json`.

## Triage of heuristic signals

A review may settle heuristic findings (`kind: heuristic`, status
`needs_review`) with a `triage` list. Scanner findings (`kind: detected`)
cannot be triaged: the engine ignores such entries.

```json
{
  "reviewer": "agent:ai-code-integrity-auditor",
  "triage": [
    {"finding": "RGF-c148b91e016b", "status": "false_positive",
     "reason": "tests/helpers.py:2 asserts a fixture flag, not behaviour under test; helper is never collected by pytest"},
    {"finding": "RGF-f78230bd1938", "status": "confirmed",
     "reason": "app.py:40 verify_token returns True for every token and guards /admin"}
  ]
}
```

- `finding` is the finding id from the run (or a fingerprint prefix).
- `status` is `confirmed` (the signal becomes a review finding and counts
  like a detected one in the gate) or `false_positive`.
- `reason` is required and should cite file:line evidence.
- Triage applies to the revision recorded, like attestations.

## Fragments from subagents

Specialist subagents are read-only. Each returns one complete review document
with `reviewer` set to `agent:<its name>`. The orchestrator (or the main
session) writes each to `.releaseguard/review-<name>.json`, records it, fixes
any validation error by correcting the document, and re-audits once all
reviews are recorded.
