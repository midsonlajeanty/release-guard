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
		Notes: fmt.Sprintf("Requires --allow-exec: it loads the project's vendor/autoload.php, which runs code. Level %d with Release Guard's own configuration; needs the Composer dependencies installed.", phpstanLevel),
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
	combined := Output{Status: model.ExecOK}
	ran := false
	for _, c := range rc.Profile.Components {
		if c.Ecosystem != "packagist" || isIgnoredPath(c.Path) {
			continue
		}
		dir := filepath.Join(rc.Root, filepath.FromSlash(c.Path))
		autoload := filepath.Join(dir, "vendor", "autoload.php")
		if _, err := os.Stat(autoload); err != nil {
			continue
		}
		ran = true
		out, err := a.analyze(ctx, rc, dir, autoload)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
		combined.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
	}
	if !ran {
		return Output{Status: model.ExecNoInput, Reason: "no vendor/autoload.php: run composer install first"}, nil
	}
	return combined, nil
}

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

func (phpstanAdapter) analyze(ctx context.Context, rc RunContext, dir, autoload string) (Output, error) {
	var broken []model.FileIssue
	var excluded []string
	// PHPStan stops at the parsing stage when a file is broken, so the second pass leaves the broken files out.
	for pass := 0; ; pass++ {
		cfg, err := phpstanConfig(rc, dir, excluded)
		if err != nil {
			return Output{}, err
		}
		out, err := run(ctx, rc, rc.TempDir, nil, "analyse", "--configuration", cfg, "--autoload-file", autoload,
			"--error-format", "json", "--no-progress", "--no-interaction", "--memory-limit", "2G")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		out.Unanalyzed = broken
		var doc phpstanReport
		if err := json.Unmarshal(out.Raw, &doc); err != nil {
			if len(broken) > 0 && strings.Contains(string(out.Stderr), "No files found to analyse") {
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
		for _, f := range files {
			rel := Rel(rc.Root, f)
			for _, m := range doc.Files[f].Messages {
				if m.Identifier == "phpstan.parse" {
					broken = append(broken, model.FileIssue{Path: rel, Line: m.Line, Reason: firstLine(m.Message)})
					excluded = append(excluded, f)
					again = true
					break
				}
				if strings.HasPrefix(m.Identifier, "phpstan.") {
					out.unanalyzed(rel, m.Line, firstLine(m.Message))
					continue
				}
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

func phpstanConfig(rc RunContext, dir string, broken []string) (string, error) {
	exclude := append([]string{}, broken...)
	for _, d := range sortedIgnored() {
		exclude = append(exclude, "*/"+d+"/*")
	}
	body, err := json.Marshal(map[string]any{"parameters": map[string]any{
		"level": phpstanLevel, "paths": []string{dir}, "tmpDir": filepath.Join(rc.TempDir, "phpstan"),
		"excludePaths": map[string]any{"analyse": exclude},
	}})
	if err != nil {
		return "", err
	}
	cfg := filepath.Join(rc.TempDir, "phpstan-"+strings.ReplaceAll(path.Clean(Rel(rc.Root, dir)), "/", "-")+".neon")
	return cfg, os.WriteFile(cfg, body, 0o600)
}
