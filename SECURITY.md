# Security policy

## Supported versions

Release Guard is pre-release (0.x). Only the latest release receives fixes.

## Reporting a vulnerability

Report privately through the repository's private vulnerability reporting (GitHub Security Advisories, "Report a vulnerability"). Do not open a public issue. Include the version, the command, a minimal reproduction and the impact.

We aim to acknowledge reports within five working days and to agree on a disclosure date with you.

## Scope

In scope: anything that lets an audited repository, scanner output, an MCP client or an agent review

- execute code or commands outside what the operator authorized,
- obtain network access, active testing or project code execution without the operator's flags or settings,
- reach a host outside the authorized scope during active testing,
- read or write files outside the project and Release Guard's own directories,
- leak secrets into reports or evidence despite redaction,
- turn a decision into `READY` without the corresponding evidence.

Out of scope: vulnerabilities in third-party scanners (report them upstream), findings that a scanner misses, and the content of synthetic fixtures under `fixtures/`, which are vulnerable on purpose.

The design assumptions are documented in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
