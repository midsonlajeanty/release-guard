---
description: Run the Release Guard architecture, code quality and AI code integrity audits and reviews
argument-hint: "[path or module to focus on]"
allowed-tools: Bash(release-guard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `release-guard-architecture` skill.

Arguments: $ARGUMENTS

- Run `release-guard audit architecture quality ai-integrity`, triage heuristic findings by reading the code, review the NOT_EXECUTED agent controls (RG-01, RG-02.C5, RG-03.C5), record and re-audit.
- If the arguments name a path or module, focus there and state the scope in each summary.
- Write review files only under `.release-guard/`. Do not modify code.
- Report with the decision template; the gate covers only these audits.
