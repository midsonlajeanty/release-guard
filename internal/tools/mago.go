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

type magoAdapter struct{}

func (magoAdapter) Definition() Definition {
	return Definition{
		ID: "mago", Name: "Mago", Kind: "external", Binary: "mago", Homepage: "https://mago.carthage.software",
		License: "MIT OR Apache-2.0", Capabilities: []string{"php-lint"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install mago", "brew install mago"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Lint only, with Release Guard's own configuration and external extensions disabled: the project's mago.toml is ignored. Style rules are not reported.",
	}
}

func (magoAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	for _, l := range p.Languages {
		if l.Name == "PHP" {
			return true, ""
		}
	}
	return false, "no PHP files"
}

type magoRule struct {
	severity model.Severity
	cwe      string
}

var magoRules = map[string]magoRule{
	"loop-does-not-iterate":        {model.SeverityLow, ""},
	"no-assign-in-condition":       {model.SeverityLow, ""},
	"no-debug-symbols":             {model.SeverityLow, "CWE-489"},
	"no-empty-catch-clause":        {model.SeverityLow, "CWE-390"},
	"no-error-control-operator":    {model.SeverityLow, ""},
	"no-eval":                      {model.SeverityMedium, "CWE-95"},
	"no-insecure-comparison":       {model.SeverityMedium, "CWE-208"},
	"no-legacy-constructor":        {model.SeverityLow, ""},
	"no-literal-password":          {model.SeverityMedium, "CWE-798"},
	"no-missing-format-argument":   {model.SeverityMedium, ""},
	"no-request-variable":          {model.SeverityLow, ""},
	"no-shell-execute-string":      {model.SeverityMedium, "CWE-78"},
	"no-short-opening-tag":         {model.SeverityLow, ""},
	"no-unsafe-finally":            {model.SeverityMedium, ""},
	"optional-param-order":         {model.SeverityLow, ""},
	"require-preg-quote-delimiter": {model.SeverityLow, ""},
	"suspicious-explode-arguments": {model.SeverityMedium, ""},
	"tainted-data-to-sink":         {model.SeverityMedium, "CWE-79"},
	"no-duplicate-match-arm":       {model.SeverityLow, ""},
	"no-self-assignment":           {model.SeverityLow, ""},
	"no-void-reference-return":     {model.SeverityLow, ""},
}

func magoConfig() string {
	var b strings.Builder
	b.WriteString("[source]\npaths = [\".\"]\nexcludes = [")
	for _, d := range sortedIgnored() {
		fmt.Fprintf(&b, "%q, ", "**/"+d+"/**")
	}
	b.WriteString("]\n")
	return b.String()
}

func (magoAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	cfg := filepath.Join(rc.TempDir, "mago.toml")
	if err := os.WriteFile(cfg, []byte(magoConfig()), 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.TempDir, nil, "--workspace", rc.Root, "--config", cfg, "--no-extensions", "--no-version-check", "--colors", "never",
		"lint", "--ignore-baseline", "--reporting-format", "json")
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	type position struct{ Line, Column int }
	var doc struct {
		Issues *[]struct {
			Code        string   `json:"code"`
			Message     string   `json:"message"`
			Notes       []string `json:"notes"`
			Help        string   `json:"help"`
			Annotations []struct {
				Message string `json:"message"`
				Kind    string `json:"kind"`
				Span    struct {
					File struct {
						Name string `json:"name"`
					} `json:"file_id"`
					Start position `json:"start"`
					End   position `json:"end"`
				} `json:"span"`
			} `json:"annotations"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || doc.Issues == nil {
		return failed(out, fmt.Sprintf("mago exited with %d: %s", out.ExitCode, out.Reason))
	}
	for _, i := range *doc.Issues {
		if len(i.Annotations) == 0 {
			continue
		}
		at := i.Annotations[0]
		for _, a := range i.Annotations {
			if a.Kind == "Primary" {
				at = a
				break
			}
		}
		rel := Rel(rc.Root, at.Span.File.Name)
		if i.Code == "parse" {
			out.unanalyzed(rel, at.Span.Start.Line, "syntax error: "+at.Message)
			continue
		}
		rule, known := magoRules[i.Code]
		if !known {
			continue
		}
		f := RawFinding{
			RuleID: "mago." + i.Code, Title: firstSentence(i.Message), Description: strings.TrimSpace(i.Message + " " + strings.Join(i.Notes, " ")),
			Severity: rule.severity, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: rel, Line: at.Span.Start.Line, EndLine: at.Span.End.Line, Column: at.Span.Start.Column, ControlID: "RG-02.C8", Recommendation: i.Help,
		}
		if rule.cwe != "" {
			f.CWE, f.References = []string{rule.cwe}, cweRefs([]string{rule.cwe})
			if rule.severity == model.SeverityMedium {
				f.ControlID, f.Related = "RG-05.C2", []string{"RG-02.C8"}
			}
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}
