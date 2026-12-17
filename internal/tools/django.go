package tools

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

const djangoSettingsVar = "DJANGO_SETTINGS_MODULE"

var (
	djangoIssue      = regexp.MustCompile(`(?m)^(\S.*?): \(([\w.]+\.([CEWID])\d+)\) (.+)$`)
	djangoCount      = regexp.MustCompile(`System check identified (no issues|\d+ issues?)`)
	djangoMigration  = regexp.MustCompile(`(?m)^Migrations for '([^']+)':\n  (\S.*)\n((?:    .*\n?)*)`)
	djangoProduction = regexp.MustCompile(`^(prod|production)\.py$`)
)

type djangoAdapter struct{}

func (djangoAdapter) Definition() Definition {
	return Definition{
		ID: "django", Name: "Django checks (project version)", Kind: "external", Binary: "python3", Homepage: "https://docs.djangoproject.com/en/stable/ref/checks/",
		License: "BSD-3-Clause", Capabilities: []string{"django-deployment", "django-migrations"}, Platforms: allPlatforms,
		Install: []string{"install Python, then the dependencies of the project in .venv or venv"}, Network: "whatever the settings of the project do",
		Risk: RiskExecProject, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it loads the settings and models of the project with the Python of its .venv or venv. Runs manage.py check --deploy with the settings named by DJANGO_SETTINGS_MODULE, or else the production settings when it finds them, or else the default ones. Runs manage.py makemigrations --check --dry-run with the default settings: nothing is written, but Django reads the migration history of the database when it can reach it. The version shown is the version of the system Python.",
	}
}

func (djangoAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupDjango, "no manage.py of Django")
}

func (djangoAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	for _, pkg := range configDirs(rc.Profile, discovery.GroupDjango) {
		dir := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		manage := path.Join(pkg, "manage.py")
		if python := projectPython(rc.Root, dir); python != "" {
			rc.Binary = python
		}
		settings := djangoSettings(rc.Profile, pkg)
		deploy := []string{"manage.py", "check", "--deploy", "--no-color"}
		if settings != "" {
			deploy = append(deploy, "--settings", settings)
		}
		for _, step := range []struct {
			args []string
			read func(text string) ([]RawFinding, bool)
		}{
			{deploy, func(text string) ([]RawFinding, bool) { return djangoIssues(text, manage, settings) }},
			{[]string{"manage.py", "makemigrations", "--check", "--dry-run", "--no-color", "--no-input"}, func(text string) ([]RawFinding, bool) { return djangoMigrations(text, pkg) }},
		} {
			out, err := run(ctx, rc, dir, map[string]string{"PYTHONDONTWRITEBYTECODE": "1", "PYTHONWARNINGS": "ignore"}, step.args...)
			if err != nil || out.Status != model.ExecOK {
				return out, err
			}
			combined.Command = out.Command
			text := strings.ReplaceAll(string(out.Raw)+"\n"+string(out.Stderr), "\r\n", "\n")
			combined.Raw = append(combined.Raw, text...)
			findings, complete := step.read(text)
			if !complete && (out.ExitCode != 0 || step.args[1] == "check") {
				combined.unanalyzed(manage, 0, step.args[1]+" failed: "+djangoError(string(out.Stderr)))
				continue
			}
			ran = true
			combined.Findings = append(combined.Findings, findings...)
		}
	}
	return combined.unlessAllFailed(ran), nil
}

func djangoIssues(text, manage, settings string) (out []RawFinding, complete bool) {
	confidence, which := model.ConfidenceMedium, "the settings "+settings
	if settings == "" {
		confidence, which = model.ConfidenceLow, "the default settings of manage.py, which may not be those of production"
	}
	for _, m := range djangoIssue.FindAllStringSubmatch(text, -1) {
		object, id, level, message := m[1], m[2], m[3], m[4]
		f := RawFinding{
			RuleID: "django." + id, Title: firstSentence(message), Description: message + " Checked with " + which + ".", Severity: model.SeverityLow, Confidence: confidence, Kind: model.KindDetected,
			Path: manage, ControlID: "RG-05.C7", Fingerprint: "django:" + manage + ":" + id + ":" + object, Recommendation: "See https://docs.djangoproject.com/en/stable/ref/checks/ for " + id + ".",
		}
		if level == "E" || level == "C" || id == "security.W009" || id == "security.W018" {
			f.Severity = model.SeverityMedium
		}
		if object != "?" {
			f.Title, f.ControlID, f.Confidence = object+": "+f.Title, "RG-02.C21", model.ConfidenceHigh
		}
		out = append(out, f)
	}
	return out, djangoCount.MatchString(text)
}

func djangoMigrations(text, pkg string) (out []RawFinding, complete bool) {
	for _, m := range djangoMigration.FindAllStringSubmatch(text, -1) {
		complete = true
		rel := path.Join(pkg, filepath.ToSlash(m[2]))
		// An installed package with a missing migration is not the project's to fix.
		if filepath.IsAbs(m[2]) || strings.HasPrefix(rel, "../") || isIgnoredPath(rel) {
			continue
		}
		var changes []string
		for line := range strings.Lines(m[3]) {
			changes = append(changes, strings.TrimSpace(line))
		}
		out = append(out, RawFinding{
			RuleID: "django.missing-migration", Title: fmt.Sprintf("Models of %s changed without a migration", m[1]), Description: "The database would not match the models: " + strings.Join(changes, "; ") + ".",
			Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: path.Join(path.Dir(path.Dir(rel)), "models.py"), ControlID: "RG-11.C5",
			Fingerprint: "django:missing-migration:" + path.Dir(rel), Recommendation: "Run manage.py makemigrations " + m[1] + ", review the file and commit it.",
		})
	}
	return out, complete
}

// djangoSettings picks the settings to check. A name set by the operator wins over a file named after production.
func djangoSettings(p model.ProjectProfile, pkg string) string {
	if name := os.Getenv(djangoSettingsVar); name != "" {
		return name
	}
	for _, f := range p.FilesOf(discovery.GroupPython) {
		rel, inside := strings.CutPrefix(f, strings.TrimPrefix(pkg+"/", "./"))
		if inside && !isIgnoredPath(f) && djangoProduction.MatchString(path.Base(f)) && path.Base(path.Dir(f)) == "settings" {
			return strings.ReplaceAll(strings.TrimSuffix(rel, ".py"), "/", ".")
		}
	}
	return ""
}

// projectPython finds the virtual environment of the project, from its directory up to the root.
func projectPython(root, dir string) string {
	for {
		for _, venv := range []string{".venv", "venv"} {
			for _, python := range []string{"bin/python", "Scripts/python.exe"} {
				file := filepath.Join(dir, venv, filepath.FromSlash(python))
				if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
					return file
				}
			}
		}
		if dir == root || dir == filepath.Dir(dir) {
			return ""
		}
		dir = filepath.Dir(dir)
	}
}

func djangoError(text string) string {
	lines := slices.DeleteFunc(strings.Split(text, "\n"), func(l string) bool { return strings.TrimSpace(l) == "" })
	if len(lines) == 0 {
		return "no message"
	}
	last := firstLine(lines[len(lines)-1])
	if strings.Contains(text, "No module named 'django'") {
		return "Django is not installed: install the dependencies of the project in .venv or venv first"
	}
	return last
}
