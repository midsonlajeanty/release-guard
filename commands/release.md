---
description: Run the ReleaseGuard production go/no-go gate and write release notes with the decision limits
argument-hint: "[--allow-exec only if you consent to running project code]"
allowed-tools: Bash(releaseguard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `releaseguard-release` skill.

Arguments: $ARGUMENTS

- Run `releaseguard audit --all --profile production`, complete the required agent reviews in mandatory audits, record them, re-run the full audit and evaluate `releaseguard gate --format json`.
- Pass `--allow-exec` only if the arguments include it or the user explicitly consents.
- Write review files only under `.releaseguard/`. Do not modify code or the policy.
- Answer with the skill's release notes, including the gate limits verbatim.
