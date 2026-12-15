# Security policy

## Supported versions

| Version | Supported |
|---|---|
| Latest 0.x release | Yes |
| Older releases | No |

## Reporting a vulnerability

Do not open a public issue. Use one of these private channels:

- **GitHub private vulnerability reporting** (preferred): [report a vulnerability](https://github.com/midsonlajeanty/release-guard/security/advisories/new)
- **Email**: [midsonlajeanty@proton.me](mailto:midsonlajeanty@proton.me)

Include the version, the command, a minimal reproduction and the impact. Remove real secrets and private code.

You will get a first response within 72 hours. Once the issue is confirmed, a fix is prepared and released as quickly as possible, with a disclosure date agreed with you. You are credited in the release notes unless you prefer to stay anonymous.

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
