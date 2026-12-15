---
name: Bug report
about: Report a problem with Release Guard
title: ''
labels: bug
assignees: midsonlajeanty
---

**Describe the bug**
What happened, and what you expected instead.

**To reproduce**

1. Command run (e.g. `release-guard audit security --offline`)
2. Relevant part of `release-guard.yaml`, if any
3. Output and exit code

**Environment**

- `release-guard version`:
- `release-guard doctor` output:
- OS:
- Used through: CLI, CI, Claude Code, Codex, Cursor, Gemini CLI or another MCP client

**Wrong finding?**
Give the rule id, the scanner, and a minimal file that shows the false positive or the missed flaw.

> Remove secrets and private code before posting. Report security vulnerabilities [privately](https://github.com/midsonlajeanty/release-guard/security/advisories/new), never in an issue.
