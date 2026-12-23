package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

const dartPackages = ".dart_tool/package_config.json"

type dartAdapter struct{}

func (dartAdapter) Definition() Definition {
	return Definition{
		ID: "dart", Name: "Dart analyzer", Kind: "external", Binary: "dart", Homepage: "https://dart.dev/tools/dart-analyze",
		License: "BSD-3-Clause", Capabilities: []string{"dart-analysis"}, Platforms: allPlatforms,
		Install: []string{"install the Dart or Flutter SDK"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Reads a copy that holds the Dart files, the pubspec.yaml files and the package lists written by dart pub get, without the analysis_options.yaml of the project, which can load analyzer plugins. Reports errors and warnings, not the lints of the project. Without dart pub get, imports of packages are not checked.",
	}
}

func (dartAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupPubspec, "no pubspec.yaml")
}

func (dartAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	dir := filepath.Join(rc.TempDir, "dart")
	for _, f := range sourceFiles(rc.Profile, ".dart") {
		if err := mirrorAs(rc.Root, dir, f, f); err != nil {
			return Output{}, err
		}
	}
	out := Output{Status: model.ExecOK}
	unresolved := map[string]bool{}
	for _, pubspec := range rc.Profile.FilesOf(discovery.GroupPubspec) {
		if isIgnoredPath(pubspec) {
			continue
		}
		if err := mirrorAs(rc.Root, dir, pubspec, pubspec); err != nil {
			return Output{}, err
		}
		pkg := path.Dir(pubspec)
		if err := copyPackageList(rc.Root, dir, pkg); err != nil {
			unresolved[pkg] = true
			out.unanalyzed(pubspec, 0, "imports of packages not checked: run dart pub get first")
		}
	}
	res, err := run(ctx, rc, dir, nil, "--suppress-analytics", "analyze", "--format=json", ".")
	if err != nil || res.Status != model.ExecOK {
		return res, err
	}
	out.Command, out.ExitCode, out.Stderr = res.Command, res.ExitCode, res.Stderr
	var doc struct {
		Diagnostics []struct {
			Code     string `json:"code"`
			Severity string `json:"severity"`
			Location struct {
				File  string `json:"file"`
				Range struct {
					Start struct{ Line, Column int } `json:"start"`
					End   struct{ Line int }         `json:"end"`
				} `json:"range"`
			} `json:"location"`
			Message string `json:"problemMessage"`
			Advice  string `json:"correctionMessage"`
			Docs    string `json:"documentation"`
		} `json:"diagnostics"`
	}
	start := strings.IndexByte(string(res.Raw), '{')
	if start < 0 || json.Unmarshal(res.Raw[start:], &doc) != nil {
		return failed(res, fmt.Sprintf("dart analyze exited with %d: %s", res.ExitCode, lastText(string(res.Raw)+"\n"+string(res.Stderr))))
	}
	out.Raw = res.Raw[start:]
	for _, d := range doc.Diagnostics {
		rel, err := filepath.Rel(dir, d.Location.File)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(d.Code, "uri_") || (strings.HasPrefix(d.Code, "undefined_") && inUnresolved(rel, unresolved)) || d.Severity == "INFO" {
			continue
		}
		severity := model.SeverityLow
		if d.Severity == "ERROR" {
			severity = model.SeverityMedium
		}
		advice := d.Advice
		if d.Docs != "" {
			advice = strings.TrimSpace(advice + " See " + d.Docs)
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "dart." + d.Code, Title: firstSentence(d.Message), Description: d.Message, Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: rel, Line: d.Location.Range.Start.Line, EndLine: d.Location.Range.End.Line, Column: d.Location.Range.Start.Column, ControlID: "RG-02.C25", Recommendation: advice,
		})
	}
	return out, nil
}

func inUnresolved(rel string, unresolved map[string]bool) bool {
	for pkg := range unresolved {
		if pkg == "." || strings.HasPrefix(rel, pkg+"/") {
			return true
		}
	}
	return false
}

// copyPackageList points the copy at the packages pub resolved. Relative entries other than the package itself lead to the original tree.
func copyPackageList(root, dir, pkg string) error {
	source := filepath.Join(root, filepath.FromSlash(pkg), filepath.FromSlash(dartPackages))
	data, err := os.ReadFile(source) //nolint:gosec // a file of the project, read as data
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	packages, _ := doc["packages"].([]any)
	for _, p := range packages {
		entry, _ := p.(map[string]any)
		uri, _ := entry["rootUri"].(string)
		if uri == "" || uri == "../" || strings.Contains(uri, ":") {
			continue
		}
		original := filepath.Join(filepath.Dir(source), filepath.FromSlash(uri))
		entry["rootUri"] = (&url.URL{Scheme: "file", Path: filepath.ToSlash(original)}).String()
	}
	data, err = json.Marshal(doc)
	if err != nil {
		return err
	}
	target := filepath.Join(dir, filepath.FromSlash(pkg), filepath.FromSlash(dartPackages))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o600)
}
