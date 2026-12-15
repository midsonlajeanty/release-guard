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

type squawkAdapter struct{}

func (squawkAdapter) Definition() Definition {
	return Definition{
		ID: "squawk", Name: "Squawk", Kind: "external", Binary: "squawk", Homepage: "https://squawkhq.com",
		License: "Apache-2.0", Capabilities: []string{"sql-migration-safety"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install squawk", "npm install -g squawk-cli"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "PostgreSQL only. Reads plain SQL migrations, not the ones written in application code. Style and timeout rules are not reported.",
	}
}

func (squawkAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if ok, why := has(p, "sql-migration", "no SQL migration files"); !ok {
		return ok, why
	}
	if !p.Has("postgresql") {
		return false, "SQL migrations found but PostgreSQL was not detected"
	}
	return true, ""
}

var squawkRules = map[string]model.Severity{
	"adding-field-with-default":         model.SeverityMedium,
	"adding-foreign-key-constraint":     model.SeverityLow,
	"adding-not-nullable-field":         model.SeverityMedium,
	"adding-required-field":             model.SeverityMedium,
	"adding-serial-primary-key-field":   model.SeverityMedium,
	"ban-drop-column":                   model.SeverityMedium,
	"ban-drop-database":                 model.SeverityHigh,
	"ban-drop-not-null":                 model.SeverityLow,
	"ban-drop-table":                    model.SeverityMedium,
	"ban-truncate-cascade":              model.SeverityHigh,
	"changing-column-type":              model.SeverityMedium,
	"constraint-missing-not-valid":      model.SeverityLow,
	"disallowed-unique-constraint":      model.SeverityMedium,
	"renaming-column":                   model.SeverityMedium,
	"renaming-table":                    model.SeverityMedium,
	"require-concurrent-index-creation": model.SeverityLow,
	"require-concurrent-index-deletion": model.SeverityLow,
	"transaction-nesting":               model.SeverityLow,
}

func (squawkAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	cfg := filepath.Join(rc.TempDir, "squawk.toml")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		return Output{}, err
	}
	args := append([]string{"--config", cfg, "--reporter", "json"}, abs(rc.Root, groupFiles(rc.Profile, "sql-migration"))...)
	out, err := run(ctx, rc, rc.TempDir, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc []struct {
		File    string `json:"file"`
		Line    int    `json:"line"`
		LineEnd int    `json:"line_end"`
		Column  int    `json:"column"`
		Message string `json:"message"`
		Note    string `json:"note"`
		Help    string `json:"help"`
		Rule    string `json:"rule_name"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, fmt.Sprintf("squawk exited with %d: %s", out.ExitCode, out.Reason))
	}
	for _, d := range doc {
		rel := Rel(rc.Root, d.File)
		if d.Rule == "syntax-error" {
			out.unanalyzed(rel, d.Line+1, "not valid PostgreSQL: "+d.Message)
			continue
		}
		sev, known := squawkRules[d.Rule]
		if !known || (strings.HasPrefix(d.Rule, "ban-drop-") && downMigration(rel)) {
			continue
		}
		fix := d.Help
		if fix == "" {
			fix = "See https://squawkhq.com/docs/" + d.Rule
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "squawk." + d.Rule, Title: "Migration: " + d.Message, Description: strings.TrimSpace(d.Message + ". " + d.Note),
			Severity: sev, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: rel, Line: d.Line + 1, EndLine: d.LineEnd + 1, Column: d.Column + 1, ControlID: "RG-11.C4", Related: []string{"RG-11.C2"},
			Recommendation: fix,
		})
	}
	return out, nil
}

func downMigration(rel string) bool {
	name := strings.ToLower(filepath.Base(rel))
	return strings.HasSuffix(name, ".down.sql") || name == "down.sql"
}
