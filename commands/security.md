---
description: Run the Release Guard security audits and contextual security reviews (AppSec, auth, API, data integrity)
argument-hint: "[path or focus] [--target URL only for an environment you own or are authorized to test]"
allowed-tools: Bash(release-guard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `release-guard-security` skill.

Arguments: $ARGUMENTS

- Run `release-guard audit security dependencies auth api database` first, then review the NOT_EXECUTED agent controls the skill lists, record them and re-audit.
- If the arguments contain a path or focus, review that scope first and state the scope in each summary.
- Run `release-guard audit pentest --target URL` only if the arguments give a URL and the user stated it is theirs or authorized. Never add `--yes` on the user's behalf.
- Write review files only under `.release-guard/`. Do not modify code.
- Report with the decision template and say this is a security-scoped gate, not a release decision.
