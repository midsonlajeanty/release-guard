package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type phpstanAdapter struct{}

const phpstanLevel = 1

func (phpstanAdapter) Definition() Definition {
	return Definition{
		ID: "phpstan", Name: "PHPStan", Kind: "external", Binary: "phpstan", Homepage: "https://phpstan.org",
		License: "MIT", Capabilities: []string{"php-types"}, Platforms: allPlatforms,
		Install: []string{"composer global require phpstan/phpstan"}, Network: "none",
		Risk: RiskExecProject, Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: fmt.Sprintf("Requires --allow-exec: it loads the project's vendor/autoload.php, which runs code. Level %d with Release Guard's own configuration, without magic methods and properties, which frameworks such as Laravel rely on, nor Blade templates; needs the Composer dependencies installed.", phpstanLevel),
	}
}

func (phpstanAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return magoAdapter{}.Applicable(p)
}

func execRefused() Output {
	return Output{Status: model.ExecSkipped, Reason: "executing project code is not authorized; pass --allow-exec"}
}

func (a phpstanAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	var packages []string
	for _, c := range rc.Profile.Components {
		dir := filepath.Join(rc.Root, filepath.FromSlash(c.Path))
		if c.Ecosystem != "packagist" || isIgnoredPath(c.Path) || slices.Contains(packages, dir) {
			continue
		}
		if _, err := os.Stat(phpAutoload(dir)); err == nil {
			packages = append(packages, dir)
		}
	}
	if len(packages) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no vendor/autoload.php: run composer install first"}, nil
	}
	combined := Output{Status: model.ExecOK}
	for _, dir := range packages {
		var nested []string
		for _, other := range packages {
			if strings.HasPrefix(other, dir+string(filepath.Separator)) {
				nested = append(nested, other)
			}
		}
		out, err := a.analyze(ctx, rc, dir, nested)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
		combined.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
	}
	return combined, nil
}

func phpAutoload(dir string) string { return filepath.Join(dir, "vendor", "autoload.php") }

type phpstanReport struct {
	Totals *struct{} `json:"totals"`
	Files  map[string]struct {
		Messages []struct {
			Message    string `json:"message"`
			Line       int    `json:"line"`
			Identifier string `json:"identifier"`
			Tip        string `json:"tip"`
		} `json:"messages"`
	} `json:"files"`
	Errors []string `json:"errors"`
}

func (phpstanAdapter) analyze(ctx context.Context, rc RunContext, dir string, nested []string) (Output, error) {
	var broken []model.FileIssue
	excluded := slices.Clone(nested)
	// PHPStan stops at the parsing stage when a file is broken, so the second pass leaves the broken files out.
	for pass := 0; ; pass++ {
		cfg, err := phpstanConfig(rc, dir, excluded)
		if err != nil {
			return Output{}, err
		}
		out, err := run(ctx, rc, rc.TempDir, nil, "analyse", "--configuration", cfg, "--autoload-file", phpAutoload(dir),
			"--error-format", "json", "--no-progress", "--no-interaction", "--memory-limit", "2G")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		out.Unanalyzed = broken
		var doc phpstanReport
		if err := json.Unmarshal(firstJSONObject(out.Raw), &doc); err != nil {
			if len(excluded) > 0 && strings.Contains(string(out.Stderr), "No files found to analyse") {
				out.Raw = nil
				return out, nil
			}
			return failed(out, fmt.Sprintf("phpstan exited with %d: %s", out.ExitCode, out.Reason))
		}
		if doc.Totals == nil || len(doc.Errors) > 0 {
			return failed(out, "phpstan: "+strings.Join(doc.Errors, "; "))
		}
		files := make([]string, 0, len(doc.Files))
		for f := range doc.Files {
			files = append(files, f)
		}
		sort.Strings(files)
		again := false
		seen := map[string]bool{}
		for _, f := range files {
			file, _, _ := strings.Cut(f, " (in context of ")
			rel := Rel(rc.Root, file)
			for _, m := range doc.Files[f].Messages {
				if m.Identifier == "phpstan.parse" {
					broken = append(broken, model.FileIssue{Path: rel, Line: m.Line, Reason: firstLine(m.Message)})
					excluded = append(excluded, file)
					again = true
					break
				}
				if strings.HasPrefix(m.Identifier, "phpstan.") {
					out.unanalyzed(rel, m.Line, firstLine(m.Message))
					continue
				}
				// A trait is analyzed once per class that uses it.
				key := fmt.Sprintf("%s:%d:%s", rel, m.Line, m.Identifier)
				if seen[key] {
					continue
				}
				seen[key] = true
				out.Findings = append(out.Findings, RawFinding{
					RuleID: "phpstan." + m.Identifier, Title: firstSentence(m.Message), Description: strings.TrimSpace(m.Message + " " + m.Tip),
					Severity: model.SeverityMedium, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
					Path: rel, Line: m.Line, ControlID: "RG-02.C11", Recommendation: "See https://phpstan.org/error-identifiers/" + m.Identifier,
				})
			}
		}
		if !again {
			return out, nil
		}
		if pass > 0 {
			return failed(out, "phpstan still reports parse errors after leaving the broken files out")
		}
	}
}

func phpstanConfig(rc RunContext, dir string, excluded []string) (string, error) {
	exclude := append(slices.Clone(excluded), "*.blade.php")
	for _, d := range sortedIgnored() {
		exclude = append(exclude, "*/"+d+"/*")
	}
	body, err := json.Marshal(map[string]any{"parameters": map[string]any{
		"level": phpstanLevel, "paths": []string{dir}, "tmpDir": filepath.Join(rc.TempDir, "phpstan"),
		"reportMagicMethods": false, "reportMagicProperties": false,
		"excludePaths": map[string]any{"analyse": exclude},
	}})
	if err != nil {
		return "", err
	}
	cfg := filepath.Join(rc.TempDir, "phpstan-"+strings.ReplaceAll(path.Clean(Rel(rc.Root, dir)), "/", "-")+".neon")
	return cfg, os.WriteFile(cfg, body, 0o600)
}
