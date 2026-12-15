package tools

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type yamllintAdapter struct{}

func (yamllintAdapter) Definition() Definition {
	return Definition{
		ID: "yamllint", Name: "yamllint", Kind: "external", Binary: "yamllint", Homepage: "https://yamllint.readthedocs.io",
		License: "GPL-3.0-or-later", Capabilities: []string{"yaml-validity"}, Platforms: allPlatforms,
		Install: []string{"pipx install yamllint", "uv tool install yamllint"}, Network: "none",
		Risk: RiskPassive, Timeout: 3 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Reports syntax errors (YAML 1.1 parser) and duplicate keys only; style rules are off. Helm templates and lockfiles are left out. The project's .yamllint is ignored, \"yamllint disable\" comments are honored.",
	}
}

func yamlFiles(p model.ProjectProfile) []string {
	charts := p.FilesOf(discovery.GroupHelm)
	var out []string
files:
	for _, f := range p.FilesOf(discovery.GroupYAML) {
		if isIgnoredPath(f) || strings.HasSuffix(f, "pnpm-lock.yaml") {
			continue
		}
		for _, c := range charts {
			if strings.HasPrefix(f, path.Join(path.Dir(c), "templates")+"/") {
				continue files
			}
		}
		out = append(out, f)
	}
	return out
}

func (yamllintAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if len(yamlFiles(p)) == 0 {
		return false, "no YAML files"
	}
	return true, ""
}

const (
	yamllintConfig = "{rules: {key-duplicates: {}}}"
	yamllintBatch  = 200
)

var yamllintLine = regexp.MustCompile(`^(.+?):(\d+):(\d+): \[\w+\] (.+) \(([\w-]+)\)$`)

func (yamllintAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	files := abs(rc.Root, yamlFiles(rc.Profile))
	combined := Output{Status: model.ExecOK}
	for start := 0; start < len(files); start += yamllintBatch {
		batch := files[start:min(start+yamllintBatch, len(files))]
		out, err := run(ctx, rc, rc.TempDir, nil, append([]string{"-f", "parsable", "-d", yamllintConfig, "--"}, batch...)...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		before := len(combined.Findings)
		for _, l := range strings.Split(string(out.Raw), "\n") {
			m := yamllintLine.FindStringSubmatch(strings.TrimRight(l, "\r"))
			if m == nil {
				continue
			}
			line, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			f := RawFinding{
				RuleID: "yamllint." + m[5], Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: Rel(rc.Root, m[1]), Line: line, Column: col, ControlID: "RG-02.C14", Description: m[4],
			}
			if m[5] == "syntax" {
				f.Confidence = model.ConfidenceMedium
				f.Severity, f.Title, f.Recommendation = model.SeverityLow, "YAML file does not parse: "+strings.TrimPrefix(m[4], "syntax error: "), "Fix the syntax, or exclude the file if it is a template."
			} else {
				f.Severity, f.Title, f.Recommendation = model.SeverityMedium, "YAML key defined twice: "+m[4], "Most parsers keep only the last value: remove one of them."
			}
			combined.Findings = append(combined.Findings, f)
		}
		if out.ExitCode > 1 || (out.ExitCode == 1 && len(combined.Findings) == before) {
			return failed(out, fmt.Sprintf("yamllint exited with %d: %s", out.ExitCode, out.Reason))
		}
		combined.Command = out.Command
		combined.Raw = append(combined.Raw, out.Raw...)
	}
	return combined, nil
}
