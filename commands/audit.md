---
description: Audit the project for release readiness with ReleaseGuard and report the evidence-based decision
argument-hint: "[audit slugs...] [--profile quick|standard|comprehensive|production|high-assurance]"
allowed-tools: Bash(releaseguard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `releaseguard` skill to audit this project.

Arguments: $ARGUMENTS

- Pass audit slugs and `--profile` from the arguments to `releaseguard audit`. With no arguments, run every applicable audit with the configured profile.
- Follow the skill workflow: doctor, discover, plan, audit, read the run, review the agent controls relevant to the request, record, re-audit, gate, fix-plan.
- Write review files only under `.releaseguard/`. Do not modify any other file.
- Do not pass `--target`, `--yes`, `--allow-exec`, `--mutation-tests` or `--auth-header-env` unless the arguments or the user explicitly ask for them.
- Answer with the skill's final answer template: decision, score, coverage, blockers, conditions, not executed, limits, next steps.
