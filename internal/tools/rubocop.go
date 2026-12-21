package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type rubocopAdapter struct{}

func (rubocopAdapter) Definition() Definition {
	return Definition{
		ID: "rubocop", Name: "RuboCop", Kind: "external", Binary: "rubocop", Homepage: "https://rubocop.org",
		License: "MIT", Capabilities: []string{"ruby-lint"}, Platforms: allPlatforms,
		Install: []string{"gem install rubocop"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Runs only the Lint and Security cops, with settings of ReleaseGuard: the .rubocop.yml and .rubocop files of the project are ignored, as they can load Ruby code. Style is not checked.",
	}
}

func (rubocopAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupRuby, "no Ruby files")
}

func (rubocopAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	config := filepath.Join(rc.TempDir, "rubocop.yml")
	exclude := []string{}
	for _, d := range sortedIgnored() {
		exclude = append(exclude, fmt.Sprintf("%q", filepath.ToSlash(rc.Root)+"/**/"+d+"/**/*"))
	}
	for _, e := range rc.Exclude {
		exclude = append(exclude, fmt.Sprintf("%q", filepath.ToSlash(filepath.Join(rc.Root, strings.TrimSuffix(e, "/")))+"/**/*"))
	}
	settings := "AllCops:\n  NewCops: enable\n  SuggestExtensions: false\n  TargetRubyVersion: 3.4\n  Exclude: [" + strings.Join(exclude, ", ") + "]\n"
	if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
		return Output{}, err
	}
	env := map[string]string{"RUBOCOP_CACHE_ROOT": rc.TempDir}
	for _, k := range []string{"GEM_HOME", "GEM_PATH"} {
		if v, ok := os.LookupEnv(k); ok {
			env[k] = v
		}
	}
	// RuboCop reads a .rubocop file of extra arguments, such as --require, from its working directory.
	out, err := run(ctx, rc, rc.TempDir, env, "--config", config, "--force-exclusion", "--only", "Lint,Security", "--format", "json", "--cache", "false", rc.Root)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc struct {
		Files []struct {
			Path     string `json:"path"`
			Offenses []struct {
				Cop      string `json:"cop_name"`
				Severity string `json:"severity"`
				Message  string `json:"message"`
				Location struct {
					Line    int `json:"start_line"`
					Column  int `json:"start_column"`
					EndLine int `json:"last_line"`
				} `json:"location"`
			} `json:"offenses"`
		} `json:"files"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || out.ExitCode > 1 {
		return failed(out, fmt.Sprintf("rubocop exited with %d: %s", out.ExitCode, firstLine(string(out.Stderr))))
	}
	for _, f := range doc.Files {
		path := filepath.FromSlash(f.Path)
		if !filepath.IsAbs(path) {
			path = filepath.Join(rc.TempDir, path)
		}
		rel := Rel(rc.Root, path)
		broken := false
		for _, o := range f.Offenses {
			if o.Cop == "Lint/Syntax" {
				if !broken {
					out.unanalyzed(rel, o.Location.Line, "syntax error: "+firstLine(o.Message))
				}
				broken = true
				continue
			}
			severity := model.SeverityLow
			if strings.HasPrefix(o.Cop, "Security/") || o.Severity == "error" {
				severity = model.SeverityMedium
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "rubocop." + o.Cop, Title: firstSentence(o.Message), Description: o.Message, Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: o.Location.Line, EndLine: o.Location.EndLine, Column: o.Location.Column, ControlID: "RG-02.C24",
				Recommendation: "See https://docs.rubocop.org/rubocop/cops.html for " + o.Cop + ".",
			})
		}
	}
	return out, nil
}
