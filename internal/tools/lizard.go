package tools

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type lizardAdapter struct{}

const (
	complexityHigh       = 20
	complexityUntestable = 50
	lizardColumns        = 11
)

func (lizardAdapter) Definition() Definition {
	return Definition{
		ID: "lizard", Name: "Lizard", Kind: "external", Binary: "lizard", Homepage: "https://github.com/terryyin/lizard",
		License: "MIT", Capabilities: []string{"complexity"}, Platforms: allPlatforms,
		Install: []string{"pipx install lizard", "uv tool install lizard"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "csv", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: fmt.Sprintf("Cyclomatic complexity per function: above %d is low severity, above %d medium. Tolerates broken syntax without reporting it.", complexityHigh, complexityUntestable),
	}
}

func (lizardAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if p.SourceFiles == 0 {
		return false, "no source files"
	}
	return true, ""
}

func (lizardAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	// lizard follows file links while walking a tree, so it reads a copy of the regular files discovery found.
	dir := filepath.Join(rc.TempDir, "src")
	var files []string
	for _, group := range []string{discovery.GroupSource, discovery.GroupTest} {
		for _, f := range rc.Profile.FilesOf(group) {
			if !isIgnoredPath(f) {
				files = append(files, f)
			}
		}
	}
	if err := mirror(rc.Root, dir, files); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.TempDir, nil, "--csv", "--ignore_warnings", "-1", "--no-gitignore", "--working_threads", "4", dir)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	if out.ExitCode != 0 {
		return failed(out, fmt.Sprintf("lizard exited with %d: %s", out.ExitCode, out.Reason))
	}
	r := csv.NewReader(bytes.NewReader(out.Raw))
	r.FieldsPerRecord = lizardColumns
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return failed(out, "unparseable lizard output: "+err.Error())
	}
	for _, row := range rows {
		ccn, err := strconv.Atoi(row[1])
		if err != nil {
			return failed(out, "unexpected lizard column: "+row[1])
		}
		if ccn <= complexityHigh {
			continue
		}
		sev := model.SeverityLow
		if ccn > complexityUntestable {
			sev = model.SeverityMedium
		}
		start, _ := strconv.Atoi(row[9])
		end, _ := strconv.Atoi(row[10])
		rel := Rel(dir, row[6])
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "lizard.complexity", Title: fmt.Sprintf("%s has a cyclomatic complexity of %d", row[7], ccn),
			Description: fmt.Sprintf("%s spans lines %d to %d with %d independent paths (threshold %d).", row[7], start, end, ccn, complexityHigh),
			Severity:    sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: rel, Line: start, EndLine: end, ControlID: "RG-02.C7",
			Recommendation: "Split the function along its branches and test each part.",
		})
	}
	return out, nil
}
