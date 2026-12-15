---
description: Verify with Release Guard that fixes resolved the findings of a baseline run
argument-hint: "[baseline run id]"
allowed-tools: Bash(release-guard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `release-guard-verify` skill.

Arguments: $ARGUMENTS

- Run `release-guard verify --run <id>` with the run id from the arguments, or `latest` when none is given (say which baseline was used).
- Findings from reviews close only through a new review on the new revision: re-read the code, record under `.release-guard/`, verify again.
- Do not modify code and do not edit `release-guard.yaml`.
- Report verified, still open, unverified, new and new blocking counts, then the new decision with its limits.
