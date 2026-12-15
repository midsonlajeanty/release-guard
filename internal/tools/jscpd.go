package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type jscpdAdapter struct{}

const (
	duplicateMinLines  = 20
	duplicateMinTokens = 150
)

const jscpdFormats = "python,php,javascript,jsx,typescript,tsx,vue,svelte,go,rust,java,kotlin,scala,groovy,csharp,fsharp,ruby,swift,dart,c,cpp"

func (jscpdAdapter) Definition() Definition {
	return Definition{
		ID: "jscpd", Name: "jscpd", Kind: "external", Binary: "jscpd", Homepage: "https://jscpd.dev",
		License: "MIT", Capabilities: []string{"duplication"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install jscpd", "npm install -g jscpd"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: fmt.Sprintf("Reports exact copies of at least %d lines and %d tokens in source code, tests excluded. Files over 1 MB are skipped without notice. The project's .jscpd.json is ignored.", duplicateMinLines, duplicateMinTokens),
	}
}

func (jscpdAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return lizardAdapter{}.Applicable(p)
}

func (jscpdAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	cfg := filepath.Join(rc.TempDir, "jscpd.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		return Output{}, err
	}
	ignore := make([]string, 0, len(sortedIgnored()))
	for _, d := range sortedIgnored() {
		ignore = append(ignore, "**/"+d+"/**")
	}
	report := filepath.Join(rc.TempDir, "jscpd-report.json")
	out, err := run(ctx, rc, rc.TempDir, nil, "--config", cfg, "--reporters", "json", "--output", rc.TempDir,
		"--min-lines", strconv.Itoa(duplicateMinLines), "--min-tokens", strconv.Itoa(duplicateMinTokens), "--format", jscpdFormats,
		"--ignore", strings.Join(ignore, ","), "--no-gitignore", "--no-colors", "--no-tips", "--absolute", rc.Root)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	raw, err := os.ReadFile(report) //nolint:gosec // path built from the run's own temporary directory
	if out.ExitCode != 0 || err != nil {
		return failed(out, fmt.Sprintf("jscpd exited with %d and no usable report: %s", out.ExitCode, out.Reason))
	}
	type side struct {
		Name       string `json:"name"`
		Start, End int
	}
	var doc struct {
		Statistics *struct{} `json:"statistics"`
		Duplicates []struct {
			Format string `json:"format"`
			Lines  int    `json:"lines"`
			Tokens int    `json:"tokens"`
			First  side   `json:"firstFile"`
			Second side   `json:"secondFile"`
		} `json:"duplicates"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Statistics == nil {
		return failed(out, "unparseable jscpd report")
	}
	if out.Raw, err = json.MarshalIndent(doc, "", " "); err != nil {
		return out, err
	}
	tests := map[string]bool{}
	for _, f := range rc.Profile.FilesOf("test") {
		tests[f] = true
	}
	for _, d := range doc.Duplicates {
		a, b := Rel(rc.Root, d.First.Name), Rel(rc.Root, d.Second.Name)
		if tests[a] || tests[b] || isIgnoredPath(b) {
			continue
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "jscpd.duplicate", Title: fmt.Sprintf("%d lines duplicated in %s", d.Lines, b),
			Description: fmt.Sprintf("%s lines %d to %d repeat %s lines %d to %d (%d tokens).", a, d.First.Start, d.First.End, b, d.Second.Start, d.Second.End, d.Tokens),
			Severity:    model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: a, Line: d.First.Start, EndLine: d.First.End, ControlID: "RG-02.C9", Related: []string{"RG-02.C5"},
			Recommendation: "Extract the shared code, or keep it duplicated on purpose and record the decision.",
		})
	}
	return out, nil
}
