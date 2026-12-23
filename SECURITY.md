# Security policy

## Supported versions

| Version | Supported |
|---|---|
| Latest 0.x release | Yes |
| Older releases | No |

## Reporting a vulnerability

Do not open a public issue. Use one of these private channels:

- **GitHub private vulnerability reporting** (preferred): [report a vulnerability](https://github.com/midsonlajeanty/releaseguard/security/advisories/new)
- **Email**: [midsonlajeanty@proton.me](mailto:midsonlajeanty@proton.me)

Include the version, the command, a minimal reproduction and the impact. Remove real secrets and private code.

You will get a first response within 72 hours. Once the issue is confirmed, a fix is prepared and released as quickly as possible, with a disclosure date agreed with you. You are credited in the release notes unless you prefer to stay anonymous.

## Withdrawing a bad release

A release stays a draft, with no tag, until CI, the security scans and the build pass; a draft whose checks failed is never published: the maintainer deletes it, or fixes `main` and runs the release job again for that draft. When a published release is broken or unsafe:

- a fixed patch release is published; a tag is never moved or reused,
- the fixed release adds a `retract` directive for the bad version to `go.mod`, so `go install ...@latest` skips it,
- the notes of the bad GitHub release say what is wrong and which version replaces it, and a security issue gets a GitHub security advisory naming the affected versions.

To go back to a known good version, run `go install github.com/midsonlajeanty/releaseguard/cmd/releaseguard@vX.Y.Z` or download its binary from the releases page.

## Scope

In scope: anything that lets an audited repository, scanner output, an MCP client or an agent review

- execute code or commands outside what the operator authorized,
- obtain network access, active testing or project code execution without the operator's flags or settings,
- reach a host outside the authorized scope during active testing,
- read or write files outside the project and ReleaseGuard's own directories,
- leak secrets into reports or evidence despite redaction,
- turn a decision into `READY` without the corresponding evidence.

Out of scope: vulnerabilities in third-party scanners (report them upstream), findings that a scanner misses, and the content of synthetic fixtures under `fixtures/`, which are vulnerable on purpose.

The design assumptions are documented in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
