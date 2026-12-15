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
		{"Brakeman", "SAST (Rails)", "not planned", account, "Brakeman Public Use License: commercial use needs a paid license. Semgrep rules cover Ruby."},
		{"gosec", "SAST (Go)", "covered", "-", "Run through golangci-lint (gosec linter enabled)."},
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
		{"cargo-audit", "Dependencies (Rust)", "evaluated", external, "Duplicate of OSV-Scanner, which reads the same RustSec advisories."},
		{"Cosign", "Provenance", "planned", external, "Verify signatures of release artifacts and images."},
		{"SonarQube", "Quality", "evaluated", "server", "Requires a running server; out of scope for the local-first core."},
		{"ESLint", "Lint (JS/TS)", "planned", "Node.js", "ESLint configs execute JavaScript: requires --allow-exec. Biome covers the safe path."},
		{"Pylint / Pyright", "Lint (Python)", "evaluated", external, "Pylint overlaps with Ruff, Pyright with mypy."},
		{"Psalm / PHP_CodeSniffer", "Lint (PHP)", "planned", "Composer dependencies", "Psalm overlaps with PHPStan and can load project plugins: requires --allow-exec."},
		{"Checkstyle", "Lint (Java)", "evaluated", external, "Style only; PMD covers likely bugs."},
		{"Detekt", "Lint (Kotlin)", "evaluated", external, "Version 1.23.8 skips files with syntax errors without a warning, and without a build its likely-bug rules gave one finding in 623 files of okio and nowinandroid."},
		{"dependency-cruiser", "Architecture", "evaluated", external, "Skips TypeScript without a warning when the typescript package is not next to it. Biome finds import cycles."},
		{"Import Linter / Deptrac / ArchUnit", "Architecture", "planned", "per ecosystem", "Rule-based boundary checks for RG-01 when the project declares rules."},
		{"Stryker / PIT / cargo-mutants", "Mutation testing", "planned", "per ecosystem", "Executes project code: requires --allow-exec."},
		{"Lighthouse / axe-core / Pa11y", "Accessibility, performance", "planned", "Node.js and a browser", "Rendered-page checks for RG-14 and RG-15."},
		{"k6 / Locust / JMeter", "Load testing", "planned", external, "Active: only against authorized targets with explicit load profiles."},
		{"Checkov", "IaC", "evaluated", external, "Overlaps with Trivy config scanning."},
		{"kube-bench", "Kubernetes", "planned", external, "kube-bench inspects a live node: active, out of default scope."},
		{"Vale", "Docs", "planned", external, "Prose rules for RG-20; needs a style chosen by the project."},
		{"oasdiff", "API contract", "planned", "Node.js or Go", "OpenAPI linting and breaking-change detection for RG-07."},
	}
}
