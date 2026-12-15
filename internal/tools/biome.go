package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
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

type biomeAdapter struct{}

var biomeExtensions = []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}

func (biomeAdapter) Definition() Definition {
	return Definition{
		ID: "biome", Name: "Biome", Kind: "external", Binary: "biome", Homepage: "https://biomejs.dev",
		License: "MIT OR Apache-2.0", Capabilities: []string{"javascript-lint", "typescript-lint"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install biome", "brew install biome", "npm install -g @biomejs/biome"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Runs with Release Guard's own configuration: the project's biome.json cannot disable rules. Style and complexity rules are off.",
	}
}

func (biomeAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	for _, l := range p.Languages {
		if l.Name == "JavaScript" || l.Name == "TypeScript" {
			return true, ""
		}
	}
	return false, "no JavaScript or TypeScript files"
}

func biomeConfig() ([]byte, error) {
	includes := make([]string, 0, len(biomeExtensions))
	for _, e := range biomeExtensions {
		includes = append(includes, "**/*"+e)
	}
	includes = append(includes, "!**/*.min.js")
	for _, d := range sortedIgnored() {
		includes = append(includes, "!**/"+d)
	}
	off := map[string]bool{"enabled": false}
	return json.Marshal(map[string]any{
		"root":      true,
		"formatter": off, "assist": off,
		"files":  map[string]any{"includes": includes},
		"linter": map[string]any{"enabled": true, "rules": map[string]any{"preset": "recommended", "style": "off", "complexity": "off"}},
	})
}

func (biomeAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	cfg, err := biomeConfig()
	if err != nil {
		return Output{}, err
	}
	if err := os.WriteFile(filepath.Join(rc.TempDir, "biome.json"), cfg, 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.Root, nil, "lint", "--config-path="+rc.TempDir, "--reporter=json", "--max-diagnostics=none",
		"--no-errors-on-unmatched", "--colors=off", ".")
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc struct {
		Summary *struct {
			NotPrinted int `json:"diagnosticsNotPrinted"`
		} `json:"summary"`
		Diagnostics []struct {
			Severity string `json:"severity"`
			Message  string `json:"message"`
			Category string `json:"category"`
			Location struct {
				Path  string                     `json:"path"`
				Start struct{ Line, Column int } `json:"start"`
				End   struct{ Line int }         `json:"end"`
			} `json:"location"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable biome output: "+err.Error())
	}
	if out.ExitCode > 1 || doc.Summary == nil {
		return failed(out, fmt.Sprintf("biome exited with %d: %s", out.ExitCode, out.Reason))
	}
	if doc.Summary.NotPrinted > 0 {
		return failed(out, fmt.Sprintf("biome withheld %d diagnostics", doc.Summary.NotPrinted))
	}
	for _, d := range doc.Diagnostics {
		rel := Rel(rc.Root, d.Location.Path)
		parts := strings.Split(d.Category, "/")
		if parts[0] != "lint" || len(parts) != 3 {
			reason := "syntax error"
			if d.Category != "parse" {
				reason = firstSentence(d.Message)
			}
			out.unanalyzed(rel, d.Location.Start.Line, reason)
			continue
		}
		group, rule := parts[1], parts[2]
		f := RawFinding{
			RuleID: "biome." + rule, Title: firstSentence(d.Message), Description: d.Message,
			Severity: biomeSeverity(group, d.Severity), Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: rel, Line: d.Location.Start.Line, EndLine: d.Location.End.Line, Column: d.Location.Start.Column,
			Recommendation: "See https://biomejs.dev/linter/", ControlID: "RG-02.C6",
		}
		switch group {
		case "security":
			f.ControlID, f.Related = "RG-05.C2", []string{"RG-02.C6"}
			if cwe := biomeCWE[rule]; cwe != "" {
				f.CWE, f.References = []string{cwe}, cweRefs([]string{cwe})
			}
		case "a11y":
			f.ControlID, f.Related = "RG-14.C1", []string{"RG-02.C6"}
		}
		out.Findings = append(out.Findings, f)
	}
	cycles, err := biomeCycles(ctx, rc)
	if err != nil {
		return failed(out, "import cycles: "+err.Error())
	}
	if cycles.Status != model.ExecOK {
		out.Status, out.Reason = cycles.Status, "import cycles: "+cycles.Reason
		return out, nil
	}
	out.Raw = append(append(out.Raw, '\n'), cycles.Raw...)
	out.Findings = append(out.Findings, cycles.Findings...)
	return out, nil
}

var typeDeclaration = regexp.MustCompile(`\.d\.[cm]?ts$`)

// Biome builds its import graph only when the configuration sits at the root of the analyzed tree.
func biomeCycles(ctx context.Context, rc RunContext) (Output, error) {
	dir := filepath.Join(rc.TempDir, "biome-cycles")
	var files []string
	for _, group := range []string{discovery.GroupSource, discovery.GroupTest} {
		for _, f := range rc.Profile.FilesOf(group) {
			if slices.Contains(biomeExtensions, strings.ToLower(path.Ext(f))) && !typeDeclaration.MatchString(f) && !isIgnoredPath(f) {
				files = append(files, f)
			}
		}
	}
	for _, c := range rc.Profile.Components {
		for _, name := range []string{"package.json", "tsconfig.json", "tsconfig.base.json", "jsconfig.json"} {
			rel := path.Join(c.Path, name)
			if fi, err := os.Lstat(filepath.Join(rc.Root, filepath.FromSlash(rel))); err == nil && fi.Mode().IsRegular() && !slices.Contains(files, rel) {
				files = append(files, rel)
			}
		}
	}
	if err := mirror(rc.Root, dir, files); err != nil {
		return Output{}, err
	}
	cfg, err := json.Marshal(map[string]any{
		"root": true, "formatter": map[string]bool{"enabled": false}, "assist": map[string]bool{"enabled": false},
		"linter": map[string]any{"rules": map[string]any{"preset": "none", "suspicious": map[string]string{"noImportCycles": "warn"}}},
	})
	if err != nil {
		return Output{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "biome.json"), cfg, 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, dir, nil, "lint", "--reporter=json", "--max-diagnostics=none", "--no-errors-on-unmatched", "--colors=off", ".")
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc struct {
		Summary     *struct{} `json:"summary"`
		Diagnostics []struct {
			Category string `json:"category"`
			Location struct {
				Path  string             `json:"path"`
				Start struct{ Line int } `json:"start"`
			} `json:"location"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || doc.Summary == nil || out.ExitCode > 1 {
		return failed(out, fmt.Sprintf("biome exited with %d while looking for import cycles: %s", out.ExitCode, out.Reason))
	}
	lines := map[string][]int{}
	for _, d := range doc.Diagnostics {
		if d.Category == "lint/suspicious/noImportCycles" {
			file := filepath.ToSlash(d.Location.Path)
			lines[file] = append(lines[file], d.Location.Start.Line)
		}
	}
	for _, file := range slices.Sorted(maps.Keys(lines)) {
		at := lines[file]
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "biome.noImportCycles", Title: fmt.Sprintf("%d import(s) of this file are part of a cycle", len(at)),
			Description: "Modules that import each other can read values before they are defined.",
			Severity:    model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: file, Line: slices.Min(at), ControlID: "RG-01.C5", Related: []string{"RG-01.C1"},
			Fingerprint: "biome:import-cycles:" + file, Recommendation: "Move the shared code to a module that imports neither side.",
		})
	}
	return out, nil
}

var biomeCWE = map[string]string{
	"noGlobalEval": "CWE-95", "noDangerouslySetInnerHtml": "CWE-79", "noDangerouslySetInnerHtmlWithChildren": "CWE-79", "noBlankTarget": "CWE-1022",
}

func biomeSeverity(group, level string) model.Severity {
	switch {
	case level == "information" || level == "info" || level == "hint":
		return model.SeverityInfo
	case level == "error" && (group == "correctness" || group == "security"):
		return model.SeverityMedium
	}
	return model.SeverityLow
}
