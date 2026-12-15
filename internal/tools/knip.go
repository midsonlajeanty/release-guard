package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type knipAdapter struct{}

func (knipAdapter) Definition() Definition {
	return Definition{
		ID: "knip", Name: "Knip", Kind: "external", Binary: "knip", Homepage: "https://knip.dev",
		License: "ISC", Capabilities: []string{"dead-code"}, Platforms: allPlatforms,
		Install: []string{"npm install -g knip"}, Network: "none",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it loads the project's configuration files (Vite, webpack, ESLint and others), which run code. Uses the project's own Knip settings, so they can hide results. Needs the npm dependencies installed.",
	}
}

func (knipAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	for _, c := range p.Components {
		if c.Ecosystem == "npm" {
			return true, ""
		}
	}
	return false, "no package.json"
}

func knipRoots(rc RunContext) []string {
	var found []string
	for _, c := range rc.Profile.Components {
		if c.Ecosystem != "npm" || isIgnoredPath(c.Path) {
			continue
		}
		dir := filepath.Join(rc.Root, filepath.FromSlash(c.Path))
		if fi, err := os.Stat(filepath.Join(dir, "node_modules")); err == nil && fi.IsDir() {
			found = append(found, path.Clean(c.Path))
		}
	}
	sort.Slice(found, func(i, j int) bool { return len(found[i]) < len(found[j]) })
	var roots []string
next:
	for _, f := range found {
		for _, r := range roots {
			if r == "." || f == r || strings.HasPrefix(f, r+"/") {
				continue next
			}
		}
		roots = append(roots, f)
	}
	return roots
}

func (a knipAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	roots := knipRoots(rc)
	if len(roots) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no node_modules: install the npm dependencies first"}, nil
	}
	combined := Output{Status: model.ExecOK}
	for _, r := range roots {
		out, err := run(ctx, rc, filepath.Join(rc.Root, filepath.FromSlash(r)), nil, "--reporter", "json", "--no-progress", "--no-suppressions", "--no-config-hints", "--no-tag-hints")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if err := parseKnip(r, rc.Exclude, &out); err != nil || out.ExitCode > 1 {
			return failed(out, fmt.Sprintf("knip exited with %d: %s", out.ExitCode, out.Reason))
		}
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
	}
	return combined, nil
}

type knipItem struct {
	Name string `json:"name"`
	Line int    `json:"line"`
}

func parseKnip(base string, exclude []string, out *Output) error {
	var doc struct {
		Issues *[]struct {
			File            string     `json:"file"`
			Files           []knipItem `json:"files"`
			Exports         []knipItem `json:"exports"`
			Types           []knipItem `json:"types"`
			Dependencies    []knipItem `json:"dependencies"`
			DevDependencies []knipItem `json:"devDependencies"`
			Unlisted        []knipItem `json:"unlisted"`
			Unresolved      []knipItem `json:"unresolved"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(firstJSONObject(out.Raw), &doc); err != nil {
		return err
	}
	if doc.Issues == nil {
		return fmt.Errorf("no issues field in the output")
	}
	manifest := path.Join(base, "package.json")
	var files, exports []string
	for _, i := range *doc.Issues {
		rel := path.Join(base, i.File)
		if discovery.Excluded(rel, exclude) {
			continue
		}
		if len(i.Files) > 0 {
			files = append(files, rel)
		}
		for _, e := range append(i.Exports, i.Types...) {
			exports = append(exports, fmt.Sprintf("%s (%s:%d)", e.Name, rel, e.Line))
		}
		each := func(items []knipItem, rule, title, recommendation string, sev model.Severity) {
			for _, d := range items {
				out.Findings = append(out.Findings, RawFinding{
					RuleID: "knip." + rule, Title: title + d.Name, Description: title + d.Name + ".", Severity: sev, Confidence: model.ConfidenceMedium,
					Kind: model.KindDetected, Path: rel, Line: d.Line, ControlID: "RG-02.C13", Recommendation: recommendation,
				})
			}
		}
		each(append(i.Dependencies, i.DevDependencies...), "unused-dependency", "Dependency never used: ", "Remove it from package.json if nothing loads it at run time.", model.SeverityLow)
		each(i.Unlisted, "unlisted-dependency", "Package used but missing from package.json: ", "Declare the package, or the next install can break the build.", model.SeverityMedium)
		each(i.Unresolved, "unresolved-import", "Import that resolves to nothing: ", "Fix the path or remove the import.", model.SeverityMedium)
	}
	group := func(names []string, rule, title string) {
		if len(names) == 0 {
			return
		}
		sort.Strings(names)
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "knip." + rule, Title: fmt.Sprintf("%d %s", len(names), title), Description: "Nothing uses: " + strings.Join(names[:min(len(names), maxListedNames)], "; ") + ".",
			Severity: model.SeverityInfo, Confidence: model.ConfidenceLow, Kind: model.KindDetected, ControlID: "RG-02.C13",
			Fingerprint: "knip:" + rule + ":" + manifest, Recommendation: "Check that no tool or framework loads them, then remove the ones that are dead.",
		})
	}
	group(files, "unused-files", "JavaScript or TypeScript file(s) look unused")
	group(exports, "unused-exports", "exported name(s) look unused")
	return nil
}
