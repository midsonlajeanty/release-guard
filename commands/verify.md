---
description: Verify with ReleaseGuard that fixes resolved the findings of a baseline run
argument-hint: "[baseline run id]"
allowed-tools: Bash(releaseguard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `releaseguard-verify` skill.

Arguments: $ARGUMENTS

- Run `releaseguard verify --run <id>` with the run id from the arguments, or `latest` when none is given (say which baseline was used).
- Findings from reviews close only through a new review on the new revision: re-read the code, record under `.releaseguard/`, verify again.
- Do not modify code and do not edit `releaseguard.yaml`.
- Report verified, still open, unverified, new and new blocking counts, then the new decision with its limits.
