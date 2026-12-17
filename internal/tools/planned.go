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
		{"TruffleHog", "Secrets", "evaluated", external, "Verification mode contacts third-party APIs; only with --no-verification under privacy-first policy. Gitleaks is the default."},
		{"detect-secrets", "Secrets", "evaluated", external, "Duplicate of Gitleaks; baseline workflow may be offered later."},
		{"Grype", "Dependencies", "evaluated", external, "Duplicate of OSV-Scanner for source scanning; useful for container images."},
		{"Syft", "SBOM", "evaluated", external, "SBOM is generated through OSV-Scanner (`release-guard sbom`); Syft for images later."},
		{"OWASP Dependency-Check", "Dependencies", "evaluated", "NVD API key recommended", "Slow database bootstrap; OSV covers the same need."},
		{"pip-audit", "Dependencies (Python)", "evaluated", external, "Duplicate of OSV-Scanner."},
		{"npm audit", "Dependencies (JS)", "evaluated", "npm", "Sends the dependency tree to the npm registry; duplicate of OSV-Scanner."},
		{"Composer audit", "Dependencies (PHP)", "evaluated", "Composer", "Duplicate of OSV-Scanner."},
		{"cargo-audit", "Dependencies (Rust)", "evaluated", external, "Duplicate of OSV-Scanner, which reads the same RustSec advisories."},
		{"SonarQube", "Quality", "evaluated", "server", "Requires a running server; out of scope for the local-first core."},
		{"Pylint / Pyright", "Lint (Python)", "evaluated", external, "Pylint overlaps with Ruff, Pyright with mypy."},
		{"Checkstyle", "Lint (Java)", "evaluated", external, "Style only; PMD covers likely bugs."},
		{"Detekt", "Lint (Kotlin)", "evaluated", external, "Version 1.23.8 skips files with syntax errors without a warning, and without a build its likely-bug rules gave one finding in 623 files of okio and nowinandroid."},
		{"dependency-cruiser", "Architecture", "evaluated", external, "Skips TypeScript without a warning when the typescript package is not next to it. Biome finds import cycles."},
		{"ArchUnit", "Architecture", "evaluated", "Java tests", "Rules are unit tests of the project: RG-09.C1 runs them with its test suite."},
		{"Locust / JMeter", "Load testing", "evaluated", external, "k6 covers the small load test; longer scenarios of the project stay with the project (RG-15.C2)."},
		{"Checkov", "IaC", "evaluated", external, "Overlaps with Trivy config scanning."},
		{"Atlas migrate lint", "Migrations (MySQL)", "evaluated", "dev database", "Since 0.38 the official binaries run migrate lint only for Atlas Pro accounts, and every run needs a disposable database, usually a Docker container. It reads SQL migration files only, not Laravel or Django migrations. The other MySQL linters found are young projects with one maintainer. The database-auditor agent reviews MySQL migrations (RG-11)."},
		{"kube-bench", "Kubernetes", "evaluated", external, "Runs as root on a Kubernetes node and hangs elsewhere. Release Guard audits a project, not a node, and never asks for root. KubeLinter and Trivy check the manifests."},
	}
}
