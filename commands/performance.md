---
description: Run the ReleaseGuard performance, reliability and observability audits and code reviews
argument-hint: "[service, path or concern to focus on]"
allowed-tools: Bash(releaseguard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `releaseguard-performance` skill.

Arguments: $ARGUMENTS

- Run `releaseguard audit performance reliability observability`, review RG-15.C1, RG-17.C2, RG-17.C3 and RG-18.C2, record and re-audit.
- Never run a load test. Measurements come only from reports the user supplies.
- Write review files only under `.releaseguard/`. Do not modify code.
- Report with the decision template and list the measurements still needed.
