package tools

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type importLinterAdapter struct{}

func (importLinterAdapter) Definition() Definition {
	return Definition{
		ID: "import-linter", Name: "Import Linter", Kind: "external", Binary: "lint-imports", Homepage: "https://import-linter.readthedocs.io",
		License: "BSD-2-Clause", Capabilities: []string{"python-architecture"}, Platforms: allPlatforms,
		Install: []string{"pipx install import-linter", "uv tool install import-linter"}, Network: "none",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: the project's configuration can name contract types, which are Python classes of the project. Checks only the contracts the project declares in setup.cfg, .importlinter or pyproject.toml. The root packages must be next to the configuration or in src.",
	}
}

func (importLinterAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupImportRules, "no Import Linter contract declared")
}

var (
	contractsSummary = regexp.MustCompile(`(?m)^Contracts: \d+ kept, (\d+) broken`)
	importStep       = regexp.MustCompile(`^(-?)\s*(\S+) -> (\S+) \(l\.(\d+)`)
	headingRule      = regexp.MustCompile(`^-{3,}$`)
)

func (importLinterAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	for _, dir := range configDirs(rc.Profile, discovery.GroupImportRules) {
		cwd := filepath.Join(rc.Root, filepath.FromSlash(dir))
		// Reports wrap at the terminal width, which would cut the import lines.
		env := map[string]string{"COLUMNS": "10000", "PYTHONDONTWRITEBYTECODE": "1"}
		config := filepath.Join(rc.Root, filepath.FromSlash(configFile(rc.Profile, discovery.GroupImportRules, dir)))
		out, err := run(ctx, rc, cwd, env, "--no-cache", "--no-logo", config)
		// Packages are looked up in the working directory; pipx installs ignore PYTHONPATH.
		if src := filepath.Join(cwd, "src"); err == nil && strings.Contains(string(out.Raw)+string(out.Stderr), "Could not find package") && insideRoot(rc.Root, src) {
			out, err = run(ctx, rc, src, env, "--no-cache", "--no-logo", config)
		}
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		text := string(out.Raw)
		summary := contractsSummary.FindStringSubmatch(text)
		if summary == nil {
			combined.unanalyzed(configFile(rc.Profile, discovery.GroupImportRules, dir), 0, "import-linter: "+pythonError(text+"\n"+string(out.Stderr)))
			continue
		}
		findings := brokenContracts(rc.Profile, dir, text)
		names := map[string]bool{}
		for _, f := range findings {
			names[f.RuleID] = true
		}
		if broken, _ := strconv.Atoi(summary[1]); len(names) < broken {
			return failed(out, fmt.Sprintf("import-linter in %s: %d broken contracts, %d read", dir, broken, len(names)))
		}
		ran = true
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, findings...)
	}
	return combined.unlessAllFailed(ran), nil
}

// unlessAllFailed keeps the results of the configurations that worked when another one, such as a test fixture, does not.
func (o Output) unlessAllFailed(ran bool) Output {
	if !ran && len(o.Unanalyzed) > 0 {
		o.Status, o.Reason = model.ExecFailed, o.Unanalyzed[0].Path+": "+o.Unanalyzed[0].Reason
	}
	return o
}

func pythonError(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if strings.HasPrefix(lines[0], "Traceback") {
		return firstLine(lines[len(lines)-1])
	}
	return firstLine(strings.Join(strings.Fields(text), " "))
}

func configDirs(p model.ProjectProfile, group string) []string {
	var dirs []string
	for _, f := range p.FilesOf(group) {
		if d := path.Dir(f); !isIgnoredPath(f) && !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

func brokenContracts(p model.ProjectProfile, dir, text string) []RawFinding {
	_, text, _ = strings.Cut(text, "\nBroken contracts\n")
	lines := strings.Split(text, "\n")
	var out []RawFinding
	contract, statement := "", ""
	open, repeated := false, false
	seen := map[string]bool{}
	add := func(rel string, line int, detail string) {
		title := fmt.Sprintf("Architecture contract %q broken: %s", contract, detail)
		out = append(out, RawFinding{
			RuleID: "import-linter." + contract, Title: title, Description: strings.TrimSpace(statement + " " + detail), Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: rel, Line: line, ControlID: "RG-01.C6", Fingerprint: "import-linter:" + dir + ":" + contract + ":" + detail,
			Recommendation: "Remove the import, or change the contract if the architecture changed on purpose.",
		})
	}
	var rest []string
	flush := func() {
		if open {
			add(configFile(p, discovery.GroupImportRules, dir), 0, strings.Join(rest, " "))
		}
		open, rest, statement = false, nil, ""
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if i+1 < len(lines) && line != "" && headingRule.MatchString(strings.TrimSpace(lines[i+1])) {
			flush()
			contract, open = line, true
			continue
		}
		if contract == "" || line == "" || headingRule.MatchString(line) {
			continue
		}
		step := importStep.FindStringSubmatch(line)
		switch {
		case step == nil:
			rest = append(rest, line)
			if strings.HasSuffix(line, ":") {
				statement = line
			}
		case step[1] == "-":
			open = false
			key := contract + "\n" + step[2] + "\n" + step[4]
			// One import can start several forbidden chains.
			if repeated = seen[key]; repeated {
				continue
			}
			seen[key] = true
			n, _ := strconv.Atoi(step[4])
			add(moduleSource(p, dir, step[2]), n, step[2]+" imports "+step[3])
		case len(out) > 0 && !repeated:
			out[len(out)-1].Description += ", then " + step[2] + " imports " + step[3]
		}
	}
	flush()
	return out
}

func configFile(p model.ProjectProfile, group, dir string) string {
	for _, f := range p.FilesOf(group) {
		if path.Dir(f) == dir {
			return f
		}
	}
	return dir
}

func moduleSource(p model.ProjectProfile, dir, module string) string {
	base := strings.ReplaceAll(module, ".", "/")
	for _, root := range []string{dir, path.Join(dir, "src")} {
		for _, suffix := range []string{".py", "/__init__.py"} {
			if f := path.Join(root, base+suffix); slices.Contains(p.FilesOf(discovery.GroupPython), f) {
				return f
			}
		}
	}
	return configFile(p, discovery.GroupImportRules, dir)
}
