package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

const (
	valeBatch   = 200
	valeStopped = 2
)

type valeAdapter struct{}

func (valeAdapter) Definition() Definition {
	return Definition{
		ID: "vale", Name: "Vale", Kind: "external", Binary: "vale", Homepage: "https://vale.sh",
		License: "MIT", Capabilities: []string{"prose-lint"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install vale", "brew install vale"}, Network: "none",
		Risk: RiskPassive, Timeout: 3 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Checks the .md files with the writing rules the project chose in .vale.ini; Release Guard brings no rule of its own. Style packages are never downloaded: run vale sync before the audit when the project does not commit them. Runs without access to other programs, because the configuration can start converters. Suggestions are not reported. Configurations below testdata and fixtures are not used.",
	}
}

func (valeAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if len(markdownFiles(p)) == 0 {
		return false, "no Markdown files"
	}
	return has(p, discovery.GroupProseRules, "no Vale configuration")
}

type valeAlert struct {
	Check    string
	Message  string
	Severity string
	Line     int
}

type valeError struct {
	Path string
	Text string
}

func (valeAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	combined := Output{Status: model.ExecOK}
	dirs := slices.DeleteFunc(configDirs(rc.Profile, discovery.GroupProseRules), func(dir string) bool {
		return slices.ContainsFunc(strings.Split(dir, "/"), func(name string) bool { return name == "testdata" || name == "fixtures" })
	})
	// The deepest configuration owns a file.
	slices.SortStableFunc(dirs, func(a, b string) int { return len(b) - len(a) })
	owned := map[string][]string{}
	for _, f := range markdownFiles(rc.Profile) {
		for _, dir := range dirs {
			if dir == "." {
				owned[dir] = append(owned[dir], f)
				break
			}
			if rel, ok := strings.CutPrefix(f, dir+"/"); ok {
				owned[dir] = append(owned[dir], rel)
				break
			}
		}
	}
	ran := false
	for _, dir := range dirs {
		config := configFile(rc.Profile, discovery.GroupProseRules, dir)
		alerts := map[string][]valeAlert{}
		usable := true
		for batch := range slices.Chunk(owned[dir], valeBatch) {
			for usable && len(batch) > 0 {
				env := map[string]string{"PATH": filepath.Join(rc.TempDir, "no-programs")}
				args := append([]string{"--config", path.Base(config), "--no-global", "--output=JSON", "--"}, batch...)
				out, err := run(ctx, rc, filepath.Join(rc.Root, filepath.FromSlash(dir)), env, args...)
				if err != nil || out.Status != model.ExecOK {
					return out, err
				}
				combined.Command, combined.Stderr = out.Command, out.Stderr
				if out.ExitCode < valeStopped {
					found := map[string][]valeAlert{}
					if err := json.Unmarshal(out.Raw, &found); err != nil {
						return failed(out, "unexpected vale output: "+err.Error())
					}
					for f, list := range found {
						alerts[path.Join(dir, filepath.ToSlash(f))] = list
					}
					combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
					ran = true
					break
				}
				// One unreadable file stops the whole run: it is set aside and the others are checked again.
				var stop valeError
				if json.Unmarshal(out.Stderr, &stop) != nil || stop.Text == "" {
					return failed(out, fmt.Sprintf("vale exited with %d: %s", out.ExitCode, out.Reason))
				}
				reason := "vale: " + strings.Join(strings.Fields(stop.Text), " ")
				if i := slices.Index(batch, filepath.ToSlash(stop.Path)); i >= 0 {
					combined.unanalyzed(path.Join(dir, batch[i]), 0, reason)
					batch = slices.Delete(slices.Clone(batch), i, i+1)
					continue
				}
				combined.unanalyzed(config, 0, strings.ReplaceAll(reason, rc.Root+string(filepath.Separator), ""))
				usable = false
			}
		}
		combined.Findings = append(combined.Findings, valeFindings(dir, alerts)...)
	}
	if !ran {
		combined.Status, combined.Reason = model.ExecNoInput, "no Markdown file below a Vale configuration"
		if len(combined.Unanalyzed) > 0 {
			combined.Reason = combined.Unanalyzed[0].Path + ": " + combined.Unanalyzed[0].Reason
		}
	}
	return combined, nil
}

// valeFindings makes one finding per rule: a style guide can match thousands of lines.
func valeFindings(dir string, alerts map[string][]valeAlert) []RawFinding {
	severities := map[string]model.Severity{"error": model.SeverityLow, "warning": model.SeverityInfo}
	files := make([]string, 0, len(alerts))
	for f := range alerts {
		files = append(files, f)
	}
	slices.Sort(files)
	var out []RawFinding
	index := map[string]int{}
	places := map[string][]string{}
	for _, f := range files {
		for _, a := range alerts[f] {
			severity, reported := severities[a.Severity]
			if !reported {
				continue
			}
			if _, known := index[a.Check]; !known {
				index[a.Check] = len(out)
				out = append(out, RawFinding{
					RuleID: "vale." + a.Check, Severity: severity, Confidence: model.ConfidenceMedium, Kind: model.KindDetected, Path: f, Line: a.Line,
					ControlID: "RG-20.C6", Fingerprint: "vale:" + dir + ":" + a.Check, Recommendation: "Rewrite the text, or change the rule in the Vale configuration.",
				})
			}
			places[a.Check] = append(places[a.Check], fmt.Sprintf("%s:%d %s", f, a.Line, a.Message))
		}
	}
	for check, i := range index {
		list := places[check]
		out[i].Title = fmt.Sprintf("Writing rule %s not followed in %d place(s)", check, len(list))
		out[i].Description = strings.Join(list[:min(len(list), maxListedNames)], "; ")
	}
	return out
}
