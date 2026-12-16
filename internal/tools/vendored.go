package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

// vendored is one configuration of a PHP tool that Composer installed in the project.
type vendored struct {
	name, dir, cwd, config, script, report string
}

// failed sets the configuration aside: the results of the other ones stay.
func (v vendored) failed(out Output, messages string) (Output, error) {
	out.Status, out.Reason = model.ExecFailed, ""
	out.unanalyzed(v.config, 0, fmt.Sprintf("%s exited with %d: %s", v.name, out.ExitCode, firstLine(strings.Join(strings.Fields(messages), " "))))
	return out, nil
}

func runVendored(ctx context.Context, rc RunContext, group, name string, one func(vendored) (Output, error)) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	for i, dir := range configDirs(rc.Profile, group) {
		v := vendored{name: name, dir: dir, cwd: filepath.Join(rc.Root, filepath.FromSlash(dir)), config: configFile(rc.Profile, group, dir), report: filepath.Join(rc.TempDir, fmt.Sprintf("%s-%d.json", name, i))}
		v.script = filepath.Join(v.cwd, "vendor", "bin", name)
		if _, err := os.Stat(v.script); err != nil {
			combined.unanalyzed(v.config, 0, "vendor/bin/"+name+" is missing next to it: run composer install first")
			continue
		}
		out, err := one(v)
		if err != nil || (out.Status != model.ExecOK && len(out.Unanalyzed) == 0) {
			return out, err
		}
		combined.Command = out.Command
		combined.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
		if out.Status != model.ExecOK {
			continue
		}
		ran = true
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
	}
	return combined.unlessAllFailed(ran), nil
}

type psalmAdapter struct{}

func (psalmAdapter) Definition() Definition {
	return Definition{
		ID: "psalm", Name: "Psalm (project version)", Kind: "external", Binary: "php", Homepage: "https://psalm.dev",
		License: "MIT", Capabilities: []string{"php-types"}, Platforms: allPlatforms,
		Install: []string{"install PHP, then composer require --dev vimeo/psalm in the project"}, Network: "none",
		Risk: RiskExecProject, Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it runs the Psalm found in the project's vendor folder, with the project's autoloader and Psalm plugins. The project's psalm.xml decides what is reported, and issues accepted in its baseline are not. Statistics are never sent to Shepherd. The version shown is the version of PHP.",
	}
}

func (psalmAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupPsalm, "no psalm.xml")
}

const (
	psalmIssuesFound = 2
	// Psalm reports an issue of level 5 or more even with lenient settings: it is a likely bug, not a missing type.
	psalmLikelyBug = 5
	psalmAlways    = -1
)

type psalmIssue struct {
	Severity string `json:"severity"`
	Type     string `json:"type"`
	Message  string `json:"message"`
	Path     string `json:"file_path"`
	Line     int    `json:"line_from"`
	EndLine  int    `json:"line_to"`
	Column   int    `json:"column_from"`
	Level    int    `json:"error_level"`
	Link     string `json:"link"`
}

func (psalmAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	return runVendored(ctx, rc, discovery.GroupPsalm, "psalm", func(v vendored) (Output, error) {
		out, err := run(ctx, rc, v.cwd, nil, v.script, "--output-format=json", "--no-cache", "--no-progress", "--monochrome")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		var issues []psalmIssue
		if json.Unmarshal(out.Raw, &issues) != nil || (out.ExitCode != 0 && out.ExitCode != psalmIssuesFound) {
			return v.failed(out, string(out.Stderr)+" "+string(out.Raw))
		}
		// The report embeds lines of the source; the evidence keeps the messages only.
		if out.Raw, err = json.Marshal(issues); err != nil {
			return out, err
		}
		for _, i := range issues {
			rel := Rel(rc.Root, i.Path)
			if i.Type == "ParseError" {
				out.unanalyzed(rel, i.Line, firstLine(i.Message))
				continue
			}
			severity := model.SeverityLow
			switch {
			case i.Severity != "error":
				severity = model.SeverityInfo
			case strings.HasPrefix(i.Type, "Tainted"):
				severity = model.SeverityHigh
			case i.Level >= psalmLikelyBug || i.Level == psalmAlways:
				severity = model.SeverityMedium
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "psalm." + i.Type, Title: firstSentence(i.Message), Description: i.Message, Severity: severity, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
				Path: rel, Line: i.Line, EndLine: i.EndLine, Column: i.Column, ControlID: "RG-02.C19", Recommendation: "See " + i.Link,
			})
		}
		return out, nil
	})
}

type phpcsAdapter struct{}

func (phpcsAdapter) Definition() Definition {
	return Definition{
		ID: "phpcs", Name: "PHP_CodeSniffer (project version)", Kind: "external", Binary: "php", Homepage: "https://github.com/PHPCSStandards/PHP_CodeSniffer",
		License: "BSD-3-Clause", Capabilities: []string{"php-style"}, Platforms: allPlatforms,
		Install: []string{"install PHP, then composer require --dev squizlabs/php_codesniffer in the project"}, Network: "none",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it runs the PHP_CodeSniffer found in the project's vendor folder, and coding standards are PHP programs. Checks the rules and files of the project's phpcs.xml, one finding per rule; does not check the syntax. Report files that phpcs.xml asks for are written, as in a normal run. The version shown is the version of PHP.",
	}
}

func (phpcsAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupPHPCS, "no phpcs.xml")
}

func (phpcsAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	return runVendored(ctx, rc, discovery.GroupPHPCS, "phpcs", func(v vendored) (Output, error) {
		args := []string{v.script, "--report=json", "--report-file=" + v.report, "--no-cache", "--no-colors", "--basepath=", "-q"}
		out, err := run(ctx, rc, v.cwd, nil, args...)
		if err == nil && strings.Contains(string(out.Raw)+string(out.Stderr), "You must supply at least one file or directory") {
			out, err = run(ctx, rc, v.cwd, nil, append(args, "--ignore=*/vendor/*,*/node_modules/*", ".")...)
		}
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		messages := string(out.Raw) + " " + string(out.Stderr)
		data, readErr := os.ReadFile(v.report)
		var doc struct {
			Totals *struct{} `json:"totals"`
			Files  map[string]struct {
				Messages []struct {
					Message string `json:"message"`
					Source  string `json:"source"`
					Type    string `json:"type"`
					Line    int    `json:"line"`
				} `json:"messages"`
			} `json:"files"`
		}
		// PHP writes an empty object as an empty list.
		data = []byte(strings.Replace(string(data), `"files":[]`, `"files":{}`, 1))
		if readErr != nil || json.Unmarshal(data, &doc) != nil || doc.Totals == nil {
			return v.failed(out, messages)
		}
		out.Raw = data
		alerts := map[string][]valeAlert{}
		for file, report := range doc.Files {
			rel := Rel(rc.Root, file)
			for _, m := range report.Messages {
				switch {
				case strings.HasPrefix(m.Source, "Internal.") && strings.HasSuffix(m.Source, "Exception"):
					out.unanalyzed(rel, m.Line, firstLine(m.Message))
				case !strings.HasPrefix(m.Source, "Internal."):
					alerts[rel] = append(alerts[rel], valeAlert{Check: m.Source, Severity: strings.ToLower(m.Type), Line: m.Line, Message: m.Message})
				}
			}
		}
		out.Findings = ruleFindings("phpcs", v.dir, "RG-02.C20", "Coding rule", "Run vendor/bin/phpcbf for what it can fix, or change the rule in "+v.config+".", alerts)
		for i, f := range out.Findings {
			if f.Severity == model.SeverityLow && (strings.Contains(f.RuleID, ".Security.") || strings.Contains(f.RuleID, ".PreparedSQL")) {
				out.Findings[i].Severity = model.SeverityMedium
			}
		}
		return out, nil
	})
}
