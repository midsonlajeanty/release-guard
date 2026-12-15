---
description: Run the Release Guard production go/no-go gate and write release notes with the decision limits
argument-hint: "[--allow-exec only if you consent to running the test suite]"
allowed-tools: Bash(release-guard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `release-guard-release` skill.

Arguments: $ARGUMENTS

- Run `release-guard audit --all --profile production`, complete the required agent reviews in mandatory audits, record them, re-run the full audit and evaluate `release-guard gate --format json`.
- Pass `--allow-exec` only if the arguments include it or the user explicitly consents.
- Write review files only under `.release-guard/`. Do not modify code or the policy.
- Answer with the skill's release notes, including the gate limits verbatim.
