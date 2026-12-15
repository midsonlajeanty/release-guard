# Vision

Teams ship code written faster than ever, often with AI assistance, and the question "is this ready for production?" is answered by intuition, a green CI badge or an agent saying it looks fine. Release Guard replaces that with a decision backed by evidence.

## What Release Guard is

- A release assurance toolkit that runs the best open-source scanners for the detected stack, keeps their raw output, normalizes the results into one model and evaluates an explicit release policy.
- An engine that AI coding agents can drive safely: agents plan, explain, review what tools cannot check, and propose fixes; the engine decides what was verified.
- Honest by construction: what did not run is reported as not executed, heuristic signals are labeled as such, and every decision lists its limits.

## What it is not

- Not a guarantee. `READY` means the checks that ran under the chosen policy found nothing blocking.
- Not a certification against OWASP, NIST, SLSA, WCAG or any other standard. Mappings exist for traceability.
- Not a replacement for scanners, for security experts or for penetration tests by authorized professionals.
- Not a cloud service. Nothing about the audited code leaves the machine.

## Principles

1. **Evidence over opinion.** A finding without a tool result, a file location or a recorded review does not exist.
2. **Coverage is part of the answer.** A score is always shown with what was executed.
3. **Safe by default.** Passive analysis only, no project code execution, no active testing, no privileged installation, unless the operator authorizes it explicitly.
4. **Untrusted input stays data.** Repositories, comments and scanner output cannot change the toolkit's rules or permissions.
5. **One engine, many hosts.** The CLI, CI templates, MCP and agent plugins all go through the same deterministic engine.
6. **No fake capability.** A planned integration is listed as planned; an adapter is called tested only when a test runs the real tool.

## Who it is for

- Developers and reviewers who want a pre-merge or pre-release check that explains itself.
- Teams using AI coding agents who need a guardrail that the agent cannot talk its way around.
- Security and platform engineers who want one normalized view across scanners, with SARIF for their existing tooling.
