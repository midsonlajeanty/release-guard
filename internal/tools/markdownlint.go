package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type markdownlintAdapter struct{}

func (markdownlintAdapter) Definition() Definition {
	return Definition{
		ID: "markdownlint", Name: "markdownlint", Kind: "external", Binary: "markdownlint-cli2", Homepage: "https://github.com/DavidAnson/markdownlint-cli2",
		License: "MIT", Capabilities: []string{"markdown-lint"}, Platforms: allPlatforms,
		Install: []string{"npm install -g markdownlint-cli2"}, Network: "none",
		Risk: RiskPassive, Timeout: 3 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--help"},
		Notes: "Reports only Markdown that renders wrong: broken headings, reversed or empty links, undefined references, uneven tables. Style rules are off. Reads a copy of the .md files, because it would run configuration scripts found in the project.",
	}
}

func (markdownlintAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if len(markdownFiles(p)) == 0 {
		return false, "no Markdown files"
	}
	return true, ""
}

var (
	markdownRules = []string{"MD011", "MD018", "MD042", "MD052", "MD056"}
	markdownLine  = regexp.MustCompile(`^(.+?):(\d+)(?::(\d+))? (?:error|warning) (MD\d+)/(\S+) (.+)$`)
	// "#946](url)" is a wrapped issue reference and "[row][0]" is an index, not broken Markdown.
	markdownProse = regexp.MustCompile(`\[Context: "#\d|definition: "\d+"\]`)
)

func (markdownlintAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	dir := filepath.Join(rc.TempDir, "markdown")
	if err := mirror(rc.Root, dir, markdownFiles(rc.Profile)); err != nil {
		return Output{}, err
	}
	rules := map[string]bool{"default": false}
	for _, r := range markdownRules {
		rules[r] = true
	}
	cfg, err := json.Marshal(map[string]any{"config": rules, "noInlineConfig": true, "noBanner": true, "noProgress": true})
	if err != nil {
		return Output{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, ".markdownlint-cli2.jsonc"), cfg, 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, dir, nil, "**/*.[mM][dD]")
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	reported := false
	for _, l := range strings.Split(string(out.Raw)+"\n"+string(out.Stderr), "\n") {
		m := markdownLine.FindStringSubmatch(strings.TrimRight(l, "\r"))
		if m == nil {
			continue
		}
		reported = true
		if markdownProse.MatchString(m[6]) {
			continue
		}
		line, _ := strconv.Atoi(m[2])
		col, _ := strconv.Atoi(m[3])
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "markdownlint." + m[5], Title: firstSentence(m[6]), Description: m[4] + ": " + m[6],
			Severity: model.SeverityLow, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: filepath.ToSlash(m[1]), Line: line, Column: col, ControlID: "RG-20.C4", Recommendation: "Fix the Markdown so the page renders as intended.",
		})
	}
	if out.ExitCode > 1 || (out.ExitCode == 1 && !reported) {
		return failed(out, fmt.Sprintf("markdownlint-cli2 exited with %d: %s", out.ExitCode, out.Reason))
	}
	return out, nil
}
