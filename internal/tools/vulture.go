package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type vultureAdapter struct{}

func (vultureAdapter) Definition() Definition {
	return Definition{
		ID: "vulture", Name: "Vulture", Kind: "external", Binary: "vulture", Homepage: "https://github.com/jendrikseipp/vulture",
		License: "MIT", Capabilities: []string{"dead-code"}, Platforms: allPlatforms,
		Install: []string{"pipx install vulture", "uv tool install vulture"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Unreachable code is reported line by line. Names that look unused are grouped in one informational finding, since frameworks call code Vulture cannot see. The project's pyproject.toml settings are ignored.",
	}
}

func (vultureAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "python", "no Python files")
}

var (
	vultureLine   = regexp.MustCompile(`^(.+?):(\d+): (.+)$`)
	vultureUnused = regexp.MustCompile(`^unused (function|class|method|property) '([^']+)'`)
)

const (
	vultureInvalidInput = 1
	vultureDeadCode     = 3
	maxListedNames      = 30
)

func (vultureAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	cfg := filepath.Join(rc.TempDir, "vulture.toml")
	if err := os.WriteFile(cfg, []byte("[tool.vulture]\n"), 0o600); err != nil {
		return Output{}, err
	}
	files := sourceFiles(rc.Profile, ".py")
	if len(files) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no Python source outside ignored directories"}, nil
	}
	// vulture follows file links while walking a tree, so it reads a copy of the regular files discovery found.
	src := filepath.Join(rc.TempDir, "src")
	if err := mirror(rc.Root, src, files); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.TempDir, nil, "--config", cfg, "--min-confidence", "60", src)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	text := string(out.Raw) + "\n" + string(out.Stderr)
	tests := map[string]bool{}
	for _, f := range rc.Profile.FilesOf("test") {
		tests[f] = true
	}
	var unused []string
	matched := false
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		m := vultureLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		matched = true
		file := filepath.FromSlash(m[1])
		if !filepath.IsAbs(file) {
			file = filepath.Join(rc.TempDir, file)
		}
		rel := Rel(src, file)
		line, _ := strconv.Atoi(m[2])
		if at, ok := strings.CutPrefix(m[3], "invalid syntax"); ok {
			out.unanalyzed(rel, line, "syntax error"+at)
			continue
		}
		rule := ""
		switch {
		case strings.HasPrefix(m[3], "unreachable code"):
			rule = "unreachable-code"
		case strings.HasPrefix(m[3], "unsatisfiable"):
			rule = "unsatisfiable-condition"
		case strings.HasPrefix(m[3], "unused"):
			if u := vultureUnused.FindStringSubmatch(m[3]); u != nil && !tests[rel] && !discovery.Excluded(rel, rc.Exclude) {
				unused = append(unused, fmt.Sprintf("%s %s (%s:%d)", u[1], u[2], rel, line))
			}
			continue
		default:
			out.unanalyzed(rel, line, m[3])
			continue
		}
		title, _, _ := strings.Cut(m[3], " (")
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "vulture." + rule, Title: "Dead code: " + title, Description: "This code can never run: " + title + ".",
			Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: rel, Line: line, ControlID: "RG-02.C10", Recommendation: "Remove the dead code, or fix the condition that hides it.",
		})
	}
	switch {
	case out.ExitCode == 0:
	case (out.ExitCode == vultureInvalidInput || out.ExitCode == vultureDeadCode) && matched:
	default:
		return failed(out, fmt.Sprintf("vulture exited with %d: %s", out.ExitCode, out.Reason))
	}
	if len(unused) > 0 {
		sort.Strings(unused)
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "vulture.possibly-unused", Title: fmt.Sprintf("%d Python name(s) look unused", len(unused)),
			Description: "No use found in the project for: " + strings.Join(unused[:min(len(unused), maxListedNames)], "; ") + ".", Severity: model.SeverityInfo, Confidence: model.ConfidenceLow,
			Kind: model.KindDetected, ControlID: "RG-02.C10", Fingerprint: "vulture:possibly-unused",
			Recommendation: "Check that no framework calls them, then remove the ones that are dead.",
		})
	}
	return out, nil
}
