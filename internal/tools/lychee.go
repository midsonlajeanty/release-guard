package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type lycheeAdapter struct{}

func (lycheeAdapter) Definition() Definition {
	return Definition{
		ID: "lychee", Name: "lychee", Kind: "external", Binary: "lychee", Homepage: "https://lychee.cli.rs",
		License: "MIT OR Apache-2.0", Capabilities: []string{"link-check"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install lychee", "cargo install --locked lychee"}, Network: "none",
		Risk: RiskPassive, Timeout: 3 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Checks links between files of the project and their anchors, always offline: web links are never requested. Links that start with / or leave the project are not judged. The project's lychee.toml and .lycheeignore are ignored.",
	}
}

func (lycheeAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return markdownlintAdapter{}.Applicable(p)
}

const (
	lycheeBrokenLinks = 2
	globCharacters    = "*?[]{}\n\r"
)

func (lycheeAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if strings.ContainsAny(filepath.ToSlash(rc.Root), globCharacters) {
		return Output{Status: model.ExecNoInput, Reason: "lychee reads the project path as a pattern: move the project to a path without * ? [ ] { }"}, nil
	}
	cfg, list := filepath.Join(rc.TempDir, "lychee.toml"), filepath.Join(rc.TempDir, "lychee-files.txt")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		return Output{}, err
	}
	var checked []string
	skipped := Output{}
	for _, f := range markdownFiles(rc.Profile) {
		if strings.ContainsAny(f, globCharacters) {
			skipped.unanalyzed(f, 0, "lychee reads the file name as a pattern")
			continue
		}
		checked = append(checked, f)
	}
	if len(checked) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no Markdown file lychee can open"}, nil
	}
	if err := os.WriteFile(list, []byte(strings.Join(abs(rc.Root, checked), "\n")+"\n"), 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.TempDir, nil, "--config", cfg, "--offline", "--no-progress", "--no-ignore", "--format", "json", "--include-fragments=anchor-only",
		"--fallback-extensions", "md,mdx,html", "--index-files", "README.md,index.md,index.html,.", "--files-from", list)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	out.Unanalyzed = skipped.Unanalyzed
	var doc struct {
		Total  *int `json:"total"`
		Errors map[string][]struct {
			URL    string `json:"url"`
			Status struct {
				Text string `json:"text"`
			} `json:"status"`
			Span struct {
				Line   int `json:"line"`
				Column int `json:"column"`
			} `json:"span"`
		} `json:"error_map"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || doc.Total == nil || (out.ExitCode != 0 && out.ExitCode != lycheeBrokenLinks) {
		return failed(out, fmt.Sprintf("lychee exited with %d: %s", out.ExitCode, out.Reason))
	}
	files := make([]string, 0, len(doc.Errors))
	for f := range doc.Errors {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		rel := Rel(rc.Root, f)
		var anchors []string
		firstAnchor := 0
		for _, e := range doc.Errors[f] {
			target, inside := linkTarget(rc.Root, e.URL)
			if !inside {
				continue
			}
			if strings.Contains(e.Status.Text, "fragment") {
				anchors = append(anchors, fmt.Sprintf("%s (line %d)", target, e.Span.Line))
				if firstAnchor == 0 || e.Span.Line < firstAnchor {
					firstAnchor = e.Span.Line
				}
				continue
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "lychee.broken-link", Title: "Link to a missing file: " + target, Description: e.Status.Text + ".",
				Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: e.Span.Line, Column: e.Span.Column, ControlID: "RG-20.C5", Recommendation: "Fix the link or restore its target.",
			})
		}
		if len(anchors) > 0 {
			sort.Strings(anchors)
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "lychee.broken-anchor", Title: fmt.Sprintf("%d link(s) to a section that was not found", len(anchors)), Description: "Targets: " + strings.Join(anchors[:min(len(anchors), maxListedNames)], "; ") + ".",
				Severity: model.SeverityInfo, Confidence: model.ConfidenceLow, Kind: model.KindDetected, Path: rel, Line: firstAnchor, ControlID: "RG-20.C5",
				Fingerprint: "lychee:anchors:" + rel, Recommendation: "Open the links: anchors of headings that contain links can be computed differently by each site.",
			})
		}
	}
	return out, nil
}

func linkTarget(root, raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" {
		return "", false
	}
	p := u.Path
	if filepath.VolumeName(root) != "" {
		p = strings.TrimPrefix(p, "/")
	}
	rel, err := filepath.Rel(root, filepath.FromSlash(p))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	if u.Fragment != "" {
		rel += "#" + u.Fragment
	}
	return rel, true
}
