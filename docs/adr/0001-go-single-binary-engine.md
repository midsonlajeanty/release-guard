# ADR 0001: Go single-binary engine, agents outside the engine

- Status: accepted
- Date: 2026-12-14

## Context

Release Guard must run on developer machines, CI runners and inside AI agent sessions, on Linux, macOS and Windows, against projects in any language. It orchestrates external scanners, enforces permissions and produces a reproducible decision. Candidates were Go, Rust, Python and TypeScript.

## Decision

The engine is written in Go and shipped as one static binary with no runtime dependency. The audit catalog, bundled Semgrep rules and report templates are embedded. AI agents never run inside the engine: they drive it through the CLI or the MCP server and contribute contextual reviews through a validated review format.

## Reasons

- A static binary installs the same way everywhere and does not depend on the audited project's language runtime, which may be absent or untrusted.
- The standard library covers process control with process groups, HTTP with custom dialers (needed to pin validated addresses for active testing), archives, hashing, JSON and templating. The only third-party module is a YAML parser.
- Concurrency for the tool worker pool and cancellation through `context` are simple and well tested.
- Go is the language of several orchestrated tools (Gitleaks, OSV-Scanner, actionlint, Trivy, golangci-lint), which helps when reading their output formats.
- Python or TypeScript would make the engine depend on an interpreter and package ecosystem on every runner; Rust would slow iteration with no requirement that needs it.

Keeping agents outside the engine keeps decisions deterministic and auditable: the same inputs produce the same findings and gate, and agent input is limited to attestations on controls that tools cannot verify.

## Consequences

- Scanners stay separate programs, which keeps GPL-licensed tools at arm's length and lets users choose versions.
- Language-specific analysis is delegated to scanners and to bundled Semgrep rules rather than reimplemented in Go.
- Plugins for each agent host are thin instruction layers over the CLI; changing behavior means changing the engine once.
