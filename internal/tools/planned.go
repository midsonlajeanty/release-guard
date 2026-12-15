package tools

type PlannedTool struct {
	Name     string `json:"name"`
	Area     string `json:"area"`
	Status   string `json:"status"`
	Requires string `json:"requires"`
	Notes    string `json:"notes"`
}

const (
	external = "external install"
	account  = "license or account"
)

func Planned() []PlannedTool {
	return []PlannedTool{
		{"CodeQL", "SAST", "not planned", account, "CodeQL CLI terms restrict use on private code without GitHub Code Security; Semgrep covers the open-source path."},
		{"SpotBugs + Find Security Bugs", "SAST (JVM)", "planned", external + ", compiled classes", "Needs a successful build; adapter to read SARIF output."},
		{"Brakeman", "SAST (Rails)", "planned", external, "JSON output; Ruby adapter pack."},
		{"gosec", "SAST (Go)", "covered", "-", "Run through golangci-lint (gosec linter enabled)."},
		{"Clippy", "Lint (Rust)", "planned", "Rust toolchain", "Executes build scripts: requires --allow-exec."},
		{"DevSkim", "SAST", "evaluated", external, "Overlaps with Semgrep rules; low priority."},
		{"OWASP ZAP", "DAST", "planned", "Docker or ZAP install", "Baseline scan behind the RG-08 scope gate; active scan never by default."},
		{"sqlmap", "DAST", "evaluated", external, "Only for explicitly authorized lab targets with --risk=1 --level=1; not integrated until isolation is proven."},
		{"Schemathesis", "API contract", "planned", external, "Property-based API tests against an authorized environment."},
		{"Playwright", "E2E, UI, a11y", "planned", "Node.js and browsers", "Screenshots and axe-core runs for RG-12 and RG-14."},
		{"TruffleHog", "Secrets", "evaluated", external, "Verification mode contacts third-party APIs; only with --no-verification under privacy-first policy. Gitleaks is the default."},
		{"detect-secrets", "Secrets", "evaluated", external, "Duplicate of Gitleaks; baseline workflow may be offered later."},
		{"Grype", "Dependencies", "evaluated", external, "Duplicate of OSV-Scanner for source scanning; useful for container images."},
		{"Syft", "SBOM", "evaluated", external, "SBOM is generated through OSV-Scanner (`release-guard sbom`); Syft for images later."},
		{"OpenSSF Scorecard", "Supply chain", "planned", "GitHub token", "Repository posture; needs network and a token, opt-in only."},
		{"OWASP Dependency-Check", "Dependencies", "evaluated", "NVD API key recommended", "Slow database bootstrap; OSV covers the same need."},
		{"pip-audit", "Dependencies (Python)", "evaluated", external, "Duplicate of OSV-Scanner."},
		{"npm audit", "Dependencies (JS)", "evaluated", "npm", "Sends the dependency tree to the npm registry; duplicate of OSV-Scanner."},
		{"Composer audit", "Dependencies (PHP)", "evaluated", "Composer", "Duplicate of OSV-Scanner."},
		{"cargo-audit / cargo-deny", "Dependencies (Rust)", "planned", external, "cargo-deny adds license and source policy checks."},
		{"govulncheck", "Dependencies (Go)", "planned", external, "Adds call-graph reachability, which OSV-Scanner lacks."},
		{"Cosign", "Provenance", "planned", external, "Verify signatures of release artifacts and images."},
		{"SonarQube", "Quality", "evaluated", "server", "Requires a running server; out of scope for the local-first core."},
		{"ESLint / Biome", "Lint (JS/TS)", "planned", "Node.js", "ESLint configs execute JavaScript: requires --allow-exec. Biome is safe to run."},
		{"Pylint / MyPy / Pyright", "Lint (Python)", "planned", external, "Type checking needs installed dependencies."},
		{"PHPStan / Psalm / PHP_CodeSniffer", "Lint (PHP)", "planned", "Composer dependencies", "PHPStan loads project bootstrap files: requires --allow-exec."},
		{"Checkstyle / PMD / Detekt", "Lint (JVM)", "planned", external, "SARIF output available."},
		{"Lizard", "Complexity", "planned", external, "Cyclomatic complexity for RG-02."},
		{"jscpd", "Duplication", "planned", "Node.js", "Duplication for RG-02."},
		{"Knip / Vulture", "Dead code", "planned", external, "Dead code for RG-02 and RG-03."},
		{"dependency-cruiser / Import Linter / Deptrac / ArchUnit", "Architecture", "planned", "per ecosystem", "Rule-based boundary checks for RG-01 when the project declares rules."},
		{"Stryker / PIT / cargo-mutants", "Mutation testing", "planned", "per ecosystem", "Executes project code: requires --allow-exec."},
		{"Lighthouse / axe-core / Pa11y", "Accessibility, performance", "planned", "Node.js and a browser", "Rendered-page checks for RG-14 and RG-15."},
		{"k6 / Locust / JMeter", "Load testing", "planned", external, "Active: only against authorized targets with explicit load profiles."},
		{"Checkov", "IaC", "evaluated", external, "Overlaps with Trivy config scanning."},
		{"KubeLinter / kube-bench", "Kubernetes", "planned", external, "kube-bench inspects a live node: active, out of default scope."},
		{"yamllint / markdownlint / Vale", "Docs", "planned", external, "Documentation quality for RG-20."},
		{"Spectral / Redocly CLI / oasdiff", "API contract", "planned", "Node.js or Go", "OpenAPI linting and breaking-change detection for RG-07."},
		{"lychee", "Docs", "planned", external, "Link checking needs network."},
	}
}
