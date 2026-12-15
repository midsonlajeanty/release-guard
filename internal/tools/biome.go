package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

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
