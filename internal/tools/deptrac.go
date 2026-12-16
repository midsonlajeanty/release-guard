package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type deptracAdapter struct{}

func (deptracAdapter) Definition() Definition {
	return Definition{
		ID: "deptrac", Name: "Deptrac (project version)", Kind: "external", Binary: "php", Homepage: "https://deptrac.github.io/deptrac/",
		License: "MIT", Capabilities: []string{"php-architecture"}, Platforms: allPlatforms,
		Install: []string{"install PHP, then composer require --dev deptrac/deptrac in the project"}, Network: "none",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it runs the Deptrac found in the project's vendor folder with the project's configuration, which can be a PHP file. Checks only the layers the project declares in deptrac.yaml or deptrac.php. The version shown is the version of PHP.",
	}
}

func (deptracAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupLayerRules, "no Deptrac layer declared")
}

const deptracViolations = 1

var phpSyntaxError = regexp.MustCompile(`(?m)^Syntax Error on File (.+)\n(.+?)(?: on line (\d+))?$`)

type deptracReport struct {
	Report *struct {
		Violations int `json:"Violations"`
		Errors     int `json:"Errors"`
	} `json:"Report"`
	Files json.RawMessage `json:"files"`
}

func (deptracAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	return runVendored(ctx, rc, discovery.GroupLayerRules, "deptrac", func(v vendored) (Output, error) {
		out, err := run(ctx, rc, v.cwd, nil, v.script, "analyse", "--formatter=json", "--no-progress", "--no-ansi", "--no-interaction", "--no-cache", "--output="+v.report)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		messages := strings.ReplaceAll(string(out.Raw)+"\n"+string(out.Stderr), "\r\n", "\n")
		data, readErr := os.ReadFile(v.report)
		var doc deptracReport
		if readErr != nil || json.Unmarshal(data, &doc) != nil || doc.Report == nil || out.ExitCode > deptracViolations {
			return v.failed(out, messages)
		}
		if doc.Report.Errors > 0 {
			out.unanalyzed(v.config, 0, fmt.Sprintf("deptrac reports %d errors", doc.Report.Errors))
		}
		out.Raw = data
		for _, m := range phpSyntaxError.FindAllStringSubmatch(messages, -1) {
			line, _ := strconv.Atoi(m[3])
			out.unanalyzed(Rel(rc.Root, strings.TrimSpace(m[1])), line, m[2])
		}
		if doc.Report.Violations > 0 {
			if err := out.layerViolations(rc.Root, v.dir, doc.Files); err != nil {
				return failed(out, "deptrac in "+v.dir+": unreadable report: "+err.Error())
			}
		}
		return out, nil
	})
}

func (o *Output) layerViolations(root, dir string, raw json.RawMessage) error {
	var files map[string]struct {
		Messages []struct {
			Message string `json:"message"`
			Line    int    `json:"line"`
			Type    string `json:"type"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &files); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	slices.Sort(names)
	for _, f := range names {
		for _, m := range files[f].Messages {
			if m.Type != "error" {
				continue
			}
			o.Findings = append(o.Findings, RawFinding{
				RuleID: "deptrac.layer-violation", Title: "Architecture layer violation: " + m.Message, Description: m.Message + ".", Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: Rel(root, f), Line: m.Line, ControlID: "RG-01.C7", Recommendation: "Remove the dependency, or change the ruleset in " + dir + " if the architecture changed on purpose.",
			})
		}
	}
	return nil
}
