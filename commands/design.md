---
description: Run the Release Guard UI design, UX and accessibility audits and heuristic reviews
argument-hint: "[screens, journeys or paths to focus on]"
allowed-tools: Bash(release-guard:*), Bash(rgd:*), Read, Grep, Glob, Write
---

Use the `release-guard-design` skill.

Arguments: $ARGUMENTS

- Run `release-guard audit design ux accessibility`. If these audits are not applicable, say so and stop.
- Review RG-12.C1 and RG-13.C1 only. Manual controls stay NOT_EXECUTED unless the user supplied the artifact.
- Write review files only under `.release-guard/`. Do not modify code.
- Report with the decision template and list the manual checks a human still has to perform.
