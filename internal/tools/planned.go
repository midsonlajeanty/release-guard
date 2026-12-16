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
		{"Brakeman", "SAST (Rails)", "not planned", account, "Brakeman Public Use License: commercial use needs a paid license. Semgrep rules cover Ruby."},
		{"gosec", "SAST (Go)", "covered", "-", "Run through golangci-lint (gosec linter enabled)."},
		{"DevSkim", "SAST", "evaluated", external, "Overlaps with Semgrep rules; low priority."},
		{"OWASP ZAP active scan", "DAST", "evaluated", external, "Sends attacks. Only the passive baseline is integrated; an active scan needs a disposable environment."},
		{"sqlmap", "DAST", "evaluated", external, "Only for explicitly authorized lab targets with --risk=1 --level=1; not integrated until isolation is proven."},
		{"Playwright", "E2E, UI", "planned", "Node.js and browsers", "Screenshots of several widths and journeys behind a login for RG-12 and RG-14."},
		{"TruffleHog", "Secrets", "evaluated", external, "Verification mode contacts third-party APIs; only with --no-verification under privacy-first policy. Gitleaks is the default."},
		{"detect-secrets", "Secrets", "evaluated", external, "Duplicate of Gitleaks; baseline workflow may be offered later."},
		{"Grype", "Dependencies", "evaluated", external, "Duplicate of OSV-Scanner for source scanning; useful for container images."},
		{"Syft", "SBOM", "evaluated", external, "SBOM is generated through OSV-Scanner (`release-guard sbom`); Syft for images later."},
		{"OpenSSF Scorecard", "Supply chain", "planned", "GitHub token", "Only the checks of the hosting account are missing (branch protection, reviews, signed releases); they need network and a token, opt-in only. Local mode is not used: one invalid Dockerfile or outside link stops it, and it reports no vulnerability when it is offline."},
		{"OWASP Dependency-Check", "Dependencies", "evaluated", "NVD API key recommended", "Slow database bootstrap; OSV covers the same need."},
		{"pip-audit", "Dependencies (Python)", "evaluated", external, "Duplicate of OSV-Scanner."},
		{"npm audit", "Dependencies (JS)", "evaluated", "npm", "Sends the dependency tree to the npm registry; duplicate of OSV-Scanner."},
		{"Composer audit", "Dependencies (PHP)", "evaluated", "Composer", "Duplicate of OSV-Scanner."},
		{"cargo-audit", "Dependencies (Rust)", "evaluated", external, "Duplicate of OSV-Scanner, which reads the same RustSec advisories."},
		{"Cosign", "Provenance", "planned", external, "Verify signatures of release artifacts and images."},
		{"SonarQube", "Quality", "evaluated", "server", "Requires a running server; out of scope for the local-first core."},
		{"Pylint / Pyright", "Lint (Python)", "evaluated", external, "Pylint overlaps with Ruff, Pyright with mypy."},
		{"Psalm / PHP_CodeSniffer", "Lint (PHP)", "planned", "Composer dependencies", "Psalm overlaps with PHPStan and can load project plugins: requires --allow-exec."},
		{"Checkstyle", "Lint (Java)", "evaluated", external, "Style only; PMD covers likely bugs."},
		{"Detekt", "Lint (Kotlin)", "evaluated", external, "Version 1.23.8 skips files with syntax errors without a warning, and without a build its likely-bug rules gave one finding in 623 files of okio and nowinandroid."},
		{"dependency-cruiser", "Architecture", "evaluated", external, "Skips TypeScript without a warning when the typescript package is not next to it. Biome finds import cycles."},
		{"ArchUnit", "Architecture", "evaluated", "Java tests", "Rules are unit tests of the project: RG-09.C1 runs them with its test suite."},
		{"PIT", "Mutation testing (Java)", "planned", "Maven or Gradle", "A build plugin: it needs a full build of the project, so --allow-exec and --mutation-tests."},
		{"k6 / Locust / JMeter", "Load testing", "planned", external, "Active: only against authorized targets with explicit load profiles."},
		{"Checkov", "IaC", "evaluated", external, "Overlaps with Trivy config scanning."},
		{"kube-bench", "Kubernetes", "planned", external, "kube-bench inspects a live node: active, out of default scope."},
	}
}
