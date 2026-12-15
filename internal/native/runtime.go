package native

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/execx"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/redact"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

type observability struct{}

func (observability) Definition() tools.Definition {
	return define("rg-observability", "Release Guard observability signals", []string{"health-checks", "structured-logging", "metrics", "secrets-in-logs"}, tools.StatusTested,
		"Presence signals only; alerting and incident handling need review.")
}

func (observability) Applicable(p model.ProjectProfile) (bool, string) {
	if !p.Has("backend") {
		return false, "no backend service detected"
	}
	return true, ""
}

var (
	healthRoute   = regexp.MustCompile(`["'\x60]/(health|healthz|livez|readyz|readiness|liveness|up|_health|status)["'\x60/]|actuator|HealthCheck|health_check|MapHealthChecks`)
	structuredLog = regexp.MustCompile(`\b(import logging|getLogger|structlog|loguru|winston|pino|bunyan|log/slog|go\.uber\.org/zap|zerolog|logrus|Monolog|Log::|LoggerFactory|slf4j|log4j|logback|tracing::|env_logger|ILogger)\b`)
	metricsLib    = regexp.MustCompile(`(?i)\b(prometheus|opentelemetry|otel|micrometer|statsd|datadog|newrelic|prom-client|metrics::)`)
	secretLogged  = regexp.MustCompile(`(?i)(log(ger)?\.\w+|console\.(log|info|debug|warn|error)|print(ln|f)?|Log::\w+|logging\.\w+)\s*\([^)]*\b(password|passwd|secret|token|api_?key|authorization)\b`)
)

func (observability) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	health, logs, metrics := false, false, false
	err := visit(ctx, rc.Root, rc.Profile.FilesOf("source"), func(rel string, lines []string, content []byte) {
		health = health || healthRoute.Match(content)
		logs = logs || structuredLog.Match(content)
		metrics = metrics || metricsLib.Match(content)
		for i, line := range lines {
			if secretLogged.MatchString(line) {
				out = append(out, tools.RawFinding{
					RuleID: "rg.observability.secret-logged", Title: "Sensitive value may be written to logs", Severity: model.SeverityMedium,
					Confidence: model.ConfidenceLow, Kind: model.KindHeuristic, Path: rel, Line: i + 1, ControlID: "RG-18.C1",
					CWE: []string{"CWE-532"}, References: []model.Reference{{Standard: "CWE", ID: "CWE-532"}},
					Recommendation: "Never log credentials or tokens; mask them at the logging layer.",
				})
			}
		}
	})
	if err != nil {
		return tools.Output{}, err
	}
	for _, rel := range append(rc.Profile.FilesOf("dockerfile"), rc.Profile.FilesOf("kubernetes")...) {
		c := string(readText(filepath.Join(rc.Root, filepath.FromSlash(rel))))
		health = health || strings.Contains(c, "HEALTHCHECK") || strings.Contains(c, "livenessProbe") || strings.Contains(c, "readinessProbe")
	}
	signal := func(ok bool, rule, title string, sev model.Severity, rec string) {
		if !ok {
			out = append(out, tools.RawFinding{RuleID: rule, Title: title, Severity: sev, Confidence: model.ConfidenceLow, Kind: model.KindHeuristic,
				ControlID: "RG-18.C1", Recommendation: rec, Fingerprint: rule})
		}
	}
	signal(health, "rg.observability.no-health-check", "No health check endpoint or probe detected", model.SeverityMedium, "Expose liveness and readiness endpoints and wire them to the orchestrator.")
	signal(logs, "rg.observability.no-structured-logging", "No logging framework detected", model.SeverityLow, "Use a structured logger with levels and correlation identifiers.")
	signal(metrics, "rg.observability.no-metrics", "No metrics or tracing library detected", model.SeverityLow, "Export service metrics (Prometheus or OpenTelemetry) for latency, errors and saturation.")
	return finish("rg-observability", out, nil), nil
}

type a11y struct{}

func (a11y) Definition() tools.Definition {
	return define("rg-a11y", "Release Guard static markup accessibility", []string{"img-alt", "html-lang", "positive-tabindex", "click-handlers"}, tools.StatusTested,
		"Static template checks only; rendered-page tools (axe-core, Lighthouse) and manual checks cover the rest of WCAG.")
}

func (a11y) Applicable(p model.ProjectProfile) (bool, string) {
	if !p.Has("web-ui") {
		return false, "no web user interface detected"
	}
	return true, ""
}

var (
	imgTag      = regexp.MustCompile(`(?is)<img\b[^>]*>`)
	altAttr     = regexp.MustCompile(`(?i)\balt\s*=|\{\.\.\.`)
	htmlTag     = regexp.MustCompile(`(?is)<html\b[^>]*>`)
	langAttr    = regexp.MustCompile(`(?i)\blang\s*=`)
	posTabindex = regexp.MustCompile(`(?i)tabindex\s*=\s*["'{]?\s*[1-9]`)
	clickDiv    = regexp.MustCompile(`(?is)<(div|span)\b[^>]*\bon(click|Click)\s*=[^>]*>`)
	roleAttr    = regexp.MustCompile(`(?i)\brole\s*=`)
)

var markupExt = map[string]bool{".html": true, ".htm": true, ".vue": true, ".svelte": true, ".astro": true, ".jsx": true, ".tsx": true, ".php": true, ".erb": true, ".twig": true, ".cshtml": true}

func (a11y) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	files := append(rc.Profile.FilesOf("html"), rc.Profile.FilesOf("source")...)
	seen := map[string]bool{}
	var targets []string
	for _, f := range files {
		if markupExt[ext(f)] && !seen[f] {
			seen[f] = true
			targets = append(targets, f)
		}
	}
	add := func(rule, title, rel string, line int, sev model.Severity, sc, rec string) {
		out = append(out, tools.RawFinding{RuleID: rule, Title: title, Severity: sev, Confidence: model.ConfidenceMedium, Kind: model.KindHeuristic,
			Path: rel, Line: line, ControlID: "RG-14.C1", Recommendation: rec, References: []model.Reference{{Standard: "WCAG", ID: sc, Version: "2.2"}}})
	}
	err := visit(ctx, rc.Root, targets, func(rel string, _ []string, content []byte) {
		for _, loc := range imgTag.FindAllIndex(content, -1) {
			if !altAttr.Match(content[loc[0]:loc[1]]) {
				add("rg.a11y.img-alt", "Image without alternative text", rel, lineAt(content, loc[0]), model.SeverityMedium, "1.1.1", "Add alt text, or alt=\"\" for decorative images.")
			}
		}
		for _, loc := range htmlTag.FindAllIndex(content, -1) {
			if !langAttr.Match(content[loc[0]:loc[1]]) {
				add("rg.a11y.html-lang", "Document language not declared", rel, lineAt(content, loc[0]), model.SeverityMedium, "3.1.1", "Set the lang attribute on the html element.")
			}
		}
		for _, loc := range posTabindex.FindAllIndex(content, -1) {
			add("rg.a11y.positive-tabindex", "Positive tabindex disrupts the focus order", rel, lineAt(content, loc[0]), model.SeverityLow, "2.4.3", "Use tabindex=\"0\" or the natural DOM order.")
		}
		for _, loc := range clickDiv.FindAllIndex(content, -1) {
			if !roleAttr.Match(content[loc[0]:loc[1]]) {
				add("rg.a11y.click-non-interactive", "Click handler on a non-interactive element", rel, lineAt(content, loc[0]), model.SeverityLow, "2.1.1", "Use a button or link, or add role, tabindex and keyboard handlers.")
			}
		}
	})
	if err != nil {
		return tools.Output{}, err
	}
	return finish("rg-a11y", out, nil), nil
}

type testRun struct{}

func (testRun) Definition() tools.Definition {
	d := define("rg-test-run", "Project test suite execution", []string{"test-execution"}, tools.StatusTested,
		"Executes the project's own test command. Requires --allow-exec: the command runs repository code.")
	d.Risk = tools.RiskExecProject
	d.Timeout = 30 * time.Minute
	return d
}

func (testRun) Applicable(p model.ProjectProfile) (bool, string) {
	if p.TestFiles == 0 {
		return false, "no test files"
	}
	return true, ""
}

func DetectTestCommand(root string, p model.ProjectProfile) []string {
	for _, c := range p.Components {
		if c.Path != "." {
			continue
		}
		switch c.Ecosystem {
		case "go":
			return []string{"go", "test", "./..."}
		case "cargo":
			return []string{"cargo", "test"}
		case "npm":
			if c.PackageManager == "bun" || c.PackageManager == "pnpm" || c.PackageManager == "yarn" {
				return []string{c.PackageManager, "test"}
			}
			return []string{"npm", "test"}
		case "pypi":
			return []string{"pytest", "-q"}
		case "packagist":
			if _, err := os.Stat(filepath.Join(root, "vendor", "bin", "pest")); err == nil {
				return []string{"vendor/bin/pest"}
			}
			return []string{"vendor/bin/phpunit"}
		case "maven":
			if _, err := os.Stat(filepath.Join(root, "gradlew")); err == nil {
				return []string{"./gradlew", "test"}
			}
			return []string{"mvn", "-q", "test"}
		case "rubygems":
			return []string{"bundle", "exec", "rake", "test"}
		}
	}
	return nil
}

func (testRun) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	if !rc.Permissions.ExecProject {
		return tools.Output{Status: model.ExecSkipped, Reason: "executing project code is not authorized; pass --allow-exec"}, nil
	}
	command := rc.Options.TestCommand
	if len(command) == 0 {
		command = DetectTestCommand(rc.Root, rc.Profile)
	}
	if len(command) == 0 {
		return tools.Output{Status: model.ExecSkipped, Reason: "no test command configured or detected; set test_command in release-guard.yaml"}, nil
	}
	bin := command[0]
	var binPath string
	if strings.HasPrefix(bin, "./") || strings.HasPrefix(bin, "vendor/") {
		candidate := filepath.Join(rc.Root, filepath.FromSlash(bin))
		if _, err := os.Stat(candidate); err == nil {
			binPath = candidate
		}
	} else if p, ok := execx.LookPath(bin); ok {
		binPath = p
	}
	if binPath == "" {
		return tools.Output{Status: model.ExecMissing, Reason: fmt.Sprintf("test command %q not found", bin), Command: command}, nil
	}
	res, err := execx.Run(ctx, execx.Command{Path: binPath, Args: command[1:], Dir: rc.Root, Timeout: rc.Timeout, Env: map[string]string{"CI": "true"}})
	if err != nil {
		return tools.Output{}, err
	}
	raw := append(append([]byte{}, res.Stdout...), res.Stderr...)
	raw = []byte(redact.String(string(raw)))
	out := tools.Output{Command: command, ExitCode: res.ExitCode, Raw: raw, Status: model.ExecOK}
	switch {
	case res.TimedOut:
		out.Status, out.Reason = model.ExecTimeout, "test suite timed out"
	case res.ExitCode != 0:
		out.Findings = append(out.Findings, tools.RawFinding{
			RuleID: "rg.tests.suite-failing", Title: fmt.Sprintf("Test suite fails (%s exited with %d)", strings.Join(command, " "), res.ExitCode),
			Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, ControlID: "RG-09.C1", Fingerprint: "suite-failing",
			Recommendation: "Fix the failing tests before release; see the evidence file for the test output.",
		})
	}
	return out, nil
}
