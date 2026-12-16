package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	for i, dir := range configDirs(rc.Profile, discovery.GroupLayerRules) {
		cwd, config := filepath.Join(rc.Root, filepath.FromSlash(dir)), configFile(rc.Profile, discovery.GroupLayerRules, dir)
		script := filepath.Join(cwd, "vendor", "bin", "deptrac")
		if _, err := os.Stat(script); err != nil {
			combined.unanalyzed(config, 0, "vendor/bin/deptrac is missing next to it: run composer install first")
			continue
		}
		report := filepath.Join(rc.TempDir, fmt.Sprintf("deptrac-%d.json", i))
		out, err := run(ctx, rc, cwd, nil, script, "analyse", "--formatter=json", "--no-progress", "--no-ansi", "--no-interaction", "--no-cache", "--output="+report)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		messages := strings.ReplaceAll(string(out.Raw)+"\n"+string(out.Stderr), "\r\n", "\n")
		data, readErr := os.ReadFile(report) //nolint:gosec // written by Deptrac in the temporary directory
		var doc deptracReport
		if readErr != nil || json.Unmarshal(data, &doc) != nil || doc.Report == nil || out.ExitCode > deptracViolations {
			combined.unanalyzed(config, 0, fmt.Sprintf("deptrac exited with %d: %s", out.ExitCode, firstLine(strings.Join(strings.Fields(messages), " "))))
			continue
		}
		if doc.Report.Errors > 0 {
			combined.unanalyzed(config, 0, fmt.Sprintf("deptrac reports %d errors", doc.Report.Errors))
		}
		out.Raw = data
		for _, m := range phpSyntaxError.FindAllStringSubmatch(messages, -1) {
			line, _ := strconv.Atoi(m[3])
			out.unanalyzed(Rel(rc.Root, strings.TrimSpace(m[1])), line, m[2])
		}
		if doc.Report.Violations > 0 {
			if err := out.layerViolations(rc.Root, dir, doc.Files); err != nil {
				return failed(out, "deptrac in "+dir+": unreadable report: "+err.Error())
			}
		}
		ran = true
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
		combined.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
	}
	return combined.unlessAllFailed(ran), nil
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
