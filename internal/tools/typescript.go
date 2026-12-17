package tools

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

var tscMessage = regexp.MustCompile(`(?m)^(.+?)\((\d+),(\d+)\): (error|warning) (TS\d+): (.+)$`)

type tscAdapter struct{}

func (tscAdapter) Definition() Definition {
	return Definition{
		ID: "tsc", Name: "TypeScript compiler (project version)", Kind: "external", Binary: "node", Homepage: "https://www.typescriptlang.org",
		License: "Apache-2.0", Capabilities: []string{"typescript-types"}, Platforms: allPlatforms,
		Install: []string{"install Node.js, then the npm dependencies of the project, which include typescript"}, Network: "none",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: runs the TypeScript found in the project's node_modules with --noEmit on each tsconfig.json, so nothing is written. The version shown is the version of Node.js.",
	}
}

func (tscAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupTSConfig, "no tsconfig.json")
}

func (tscAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	seen := map[string]bool{}
	for _, pkg := range configDirs(rc.Profile, discovery.GroupTSConfig) {
		config := configFile(rc.Profile, discovery.GroupTSConfig, pkg)
		dir := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		script := nodeScript(rc.Root, dir, "typescript/bin/tsc")
		if script == "" {
			combined.unanalyzed(config, 0, "TypeScript is not installed: install the npm dependencies first")
			continue
		}
		out, err := run(ctx, rc, dir, nil, script, "--project", filepath.Base(config), "--noEmit", "--pretty", "false")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		text := string(out.Raw)
		messages := tscMessage.FindAllStringSubmatch(text, -1)
		if out.ExitCode != 0 && len(messages) == 0 {
			combined.unanalyzed(config, 0, "tsc failed: "+lastText(text+"\n"+string(out.Stderr)))
			continue
		}
		ran = true
		combined.Command = out.Command
		combined.Raw = append(combined.Raw, text...)
		for _, m := range messages {
			rel := Rel(rc.Root, filepath.Join(dir, filepath.FromSlash(m[1])))
			line, _ := strconv.Atoi(m[2])
			column, _ := strconv.Atoi(m[3])
			key := rel + ":" + m[2] + ":" + m[3] + ":" + m[5]
			switch {
			case seen[key]:
				continue
			case path.Base(rel) == path.Base(config) || strings.HasPrefix(path.Base(rel), "tsconfig"):
				combined.unanalyzed(config, line, "the settings are broken: "+m[6])
				continue
			}
			seen[key] = true
			combined.Findings = append(combined.Findings, RawFinding{
				RuleID: "tsc." + m[5], Title: firstSentence(m[6]), Description: m[6], Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: line, Column: column, ControlID: "RG-02.C23", Recommendation: fmt.Sprintf("Fix the type error. See https://typescript.tv/errors/#%s", strings.ToLower(m[5])),
			})
		}
	}
	return combined.unlessAllFailed(ran), nil
}
