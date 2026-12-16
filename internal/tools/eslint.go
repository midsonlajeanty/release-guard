package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type eslintAdapter struct{}

func (eslintAdapter) Definition() Definition {
	return Definition{
		ID: "eslint", Name: "ESLint (project version)", Kind: "external", Binary: "node", Homepage: "https://eslint.org",
		License: "MIT", Capabilities: []string{"javascript-lint", "typescript-lint"}, Platforms: allPlatforms,
		Install: []string{"install Node.js, then the npm dependencies of the project"}, Network: "none",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it runs the ESLint found in the project's node_modules with the project's configuration and plugins, which are programs. The project's settings decide what is reported. The version shown is the version of Node.js.",
	}
}

func (eslintAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return knipAdapter{}.Applicable(p)
}

var eslintConfigs = []string{
	"eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", "eslint.config.mts", "eslint.config.cts",
	".eslintrc.js", ".eslintrc.cjs", ".eslintrc.yaml", ".eslintrc.yml", ".eslintrc.json", ".eslintrc",
}

const (
	eslintProblems = 1
	eslintWarning  = 1
)

func (eslintAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	var missing []string
	var configured []string
	for _, c := range rc.Profile.Components {
		if p := path.Clean(c.Path); c.Ecosystem == "npm" && !isIgnoredPath(p) && !slices.Contains(configured, p) && anyFile(filepath.Join(rc.Root, filepath.FromSlash(p)), eslintConfigs) {
			configured = append(configured, p)
		}
	}
	for i, pkg := range configured {
		dir := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		script := nodeScript(rc.Root, dir, "eslint/bin/eslint.js")
		if script == "" {
			missing = append(missing, pkg)
			continue
		}
		ran = true
		report := filepath.Join(rc.TempDir, fmt.Sprintf("eslint-%d.json", i))
		out, err := run(ctx, rc, dir, nil, script, "--no-error-on-unmatched-pattern", "--format", "json", "--output-file", report, ".")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if err := parseESLint(rc.Root, report, func(rel string) bool { return closestDir(configured, rel) == pkg }, &out); err != nil || out.ExitCode > eslintProblems {
			return failed(out, fmt.Sprintf("eslint in %s exited with %d: %s", pkg, out.ExitCode, eslintError(string(out.Stderr))))
		}
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
		combined.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
	}
	if !ran {
		return Output{Status: model.ExecNoInput, Reason: "no ESLint configuration with ESLint installed in node_modules"}, nil
	}
	if len(missing) > 0 {
		return failed(combined, "ESLint is configured but not installed in "+strings.Join(missing, ", "))
	}
	return combined, nil
}

// nodeScript looks for a program as Node.js does, from the package up to the project root: workspaces install it once at the root.
func nodeScript(root, dir, name string) string {
	for {
		script := filepath.Join(dir, "node_modules", filepath.FromSlash(name))
		if fi, err := os.Stat(script); err == nil && fi.Mode().IsRegular() {
			return script
		}
		if dir == filepath.Clean(root) || dir == filepath.Dir(dir) {
			return ""
		}
		dir = filepath.Dir(dir)
	}
}

func anyFile(dir string, names []string) bool {
	for _, n := range names {
		if fi, err := os.Stat(filepath.Join(dir, n)); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}

type eslintFile struct {
	Path     string `json:"filePath"`
	Messages []struct {
		Rule    string `json:"ruleId"`
		Level   int    `json:"severity"`
		Fatal   bool   `json:"fatal,omitempty"`
		Message string `json:"message"`
		Line    int    `json:"line"`
		Column  int    `json:"column"`
		EndLine int    `json:"endLine,omitempty"`
	} `json:"messages"`
}

// closestDir names the configured package that owns a file: the run of a parent package also visits the files of its children.
func closestDir(dirs []string, rel string) string {
	closest := "."
	for _, d := range dirs {
		if strings.HasPrefix(rel, d+"/") && (closest == "." || len(d) > len(closest)) {
			closest = d
		}
	}
	return closest
}

func eslintError(stderr string) string {
	for line := range strings.Lines(stderr) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "Oops!") && !strings.HasPrefix(line, "ESLint:") {
			return firstLine(line)
		}
	}
	return "no error message"
}

func parseESLint(root, report string, owned func(rel string) bool, out *Output) error {
	data, err := os.ReadFile(report) //nolint:gosec // written by this adapter in the temporary directory
	if err != nil {
		return err
	}
	var files []eslintFile
	if err := json.Unmarshal(data, &files); err != nil {
		return err
	}
	// The report embeds the source of every file; the evidence keeps the messages only.
	if out.Raw, err = json.Marshal(files); err != nil {
		return err
	}
	for _, f := range files {
		rel := Rel(root, f.Path)
		if !owned(rel) {
			continue
		}
		for _, m := range f.Messages {
			if m.Fatal {
				out.unanalyzed(rel, m.Line, firstLine(m.Message))
				continue
			}
			if m.Rule == "" {
				continue
			}
			severity := model.SeverityLow
			if m.Level == eslintWarning {
				severity = model.SeverityInfo
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "eslint." + m.Rule, Title: firstSentence(m.Message), Description: m.Message,
				Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: m.Line, EndLine: m.EndLine, Column: m.Column, ControlID: "RG-02.C17", Recommendation: "Fix the code, or change the rule in the project's ESLint configuration.",
			})
		}
	}
	return nil
}
