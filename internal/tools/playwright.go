package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type playwrightAdapter struct{}

func (playwrightAdapter) Definition() Definition {
	return Definition{
		ID: "playwright", Name: "Playwright (project version)", Kind: "external", Binary: "node", Homepage: "https://playwright.dev",
		License: "Apache-2.0", Capabilities: []string{"browser-tests"}, Platforms: allPlatforms,
		Install: []string{"install Node.js, then the npm dependencies of the project and its browsers (npx playwright install)"}, Network: "whatever the tests of the project do",
		Risk: RiskExecProject, Timeout: 20 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it runs the browser tests of the project with the Playwright found in its node_modules, and the server its configuration starts. The tests decide which addresses they reach: read them first if they can use a shared environment. Runs with CI=1; missing reference images are not created. The version shown is the version of Node.js.",
	}
}

func (playwrightAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupPlaywright, "no Playwright configuration")
}

type playwrightSuite struct {
	Title string `json:"title"`
	Specs []struct {
		Title string `json:"title"`
		File  string `json:"file"`
		Line  int    `json:"line"`
		Tests []struct {
			Project string `json:"projectName"`
			Status  string `json:"status"`
			Results []struct {
				Error *playwrightError `json:"error,omitempty"`
			} `json:"results"`
		} `json:"tests"`
	} `json:"specs"`
	Suites []playwrightSuite `json:"suites,omitempty"`
}

type playwrightError struct {
	Message  string `json:"message"`
	Location struct {
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"location"`
}

type playwrightReport struct {
	Config struct {
		Root string `json:"rootDir"`
	} `json:"config"`
	Suites []playwrightSuite `json:"suites"`
	Errors []playwrightError `json:"errors"`
	Stats  *struct {
		Passed  int `json:"expected"`
		Failed  int `json:"unexpected"`
		Flaky   int `json:"flaky"`
		Skipped int `json:"skipped"`
	} `json:"stats"`
}

const (
	playwrightNoBrowser   = "Executable doesn't exist"
	playwrightNoReference = "A snapshot doesn't exist"
)

var ansiColor = regexp.MustCompile("\x1b\\[[0-9;]*m")

func (playwrightAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	// The server of the tests runs in its own process group: Playwright stops it on SIGINT only.
	rc.interrupt = true
	combined := Output{Status: model.ExecOK}
	var summaries []string
	var evidence []any
	for i, pkg := range configDirs(rc.Profile, discovery.GroupPlaywright) {
		dir := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		config := configFile(rc.Profile, discovery.GroupPlaywright, pkg)
		script := nodeScript(rc.Root, dir, "@playwright/test/cli.js")
		if script == "" {
			combined.unanalyzed(config, 0, "Playwright is configured but not installed: install the npm dependencies first")
			continue
		}
		report := filepath.Join(rc.TempDir, fmt.Sprintf("playwright-%d.json", i))
		env := map[string]string{"CI": "1", "PLAYWRIGHT_JSON_OUTPUT_FILE": report, "PLAYWRIGHT_JSON_OUTPUT_NAME": report}
		if browsers, ok := os.LookupEnv("PLAYWRIGHT_BROWSERS_PATH"); ok {
			env["PLAYWRIGHT_BROWSERS_PATH"] = browsers
		}
		out, err := run(ctx, rc, dir, env, script, "test", "--config", filepath.Join(rc.Root, filepath.FromSlash(config)), "--reporter=json",
			"--output", filepath.Join(rc.TempDir, fmt.Sprintf("playwright-%d", i)), "--update-snapshots=none")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		combined.Command = out.Command
		data, readErr := os.ReadFile(report) //nolint:gosec // written by Playwright in the temporary directory
		var doc playwrightReport
		if err := errors.Join(readErr, json.Unmarshal(data, &doc)); err != nil || doc.Stats == nil {
			return failed(out, fmt.Sprintf("playwright in %s exited with %d: %s", displayDir(rc.Root, dir), out.ExitCode, firstLine(ansiColor.ReplaceAllString(string(out.Stderr)+string(out.Raw), ""))))
		}
		for _, e := range doc.Errors {
			at := config
			if e.Location.File != "" {
				at = Rel(rc.Root, e.Location.File)
			}
			combined.unanalyzed(at, e.Location.Line, strings.ReplaceAll(plainError(e.Message), rc.Root+string(filepath.Separator), ""))
		}
		for _, s := range doc.Suites {
			if err := combined.browserTests(rc.Root, doc.Config.Root, "", s); err != nil {
				return failed(out, err.Error())
			}
		}
		doc.Config.Root = Rel(rc.Root, doc.Config.Root)
		evidence = append(evidence, doc)
		if n := doc.Stats.Passed + doc.Stats.Failed + doc.Stats.Flaky; n > 0 {
			summaries = append(summaries, fmt.Sprintf("%s: %d browser tests, %d passed, %d failed, %d unstable, %d skipped", displayDir(rc.Root, dir), n+doc.Stats.Skipped, doc.Stats.Passed, doc.Stats.Failed, doc.Stats.Flaky, doc.Stats.Skipped))
		}
	}
	combined.Raw, _ = json.MarshalIndent(evidence, "", "  ")
	combined.Reason = strings.Join(summaries, "; ")
	if len(summaries) == 0 && len(combined.Unanalyzed) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no browser test ran"}, nil
	}
	return combined.unlessAllFailed(len(summaries) > 0), nil
}

func (o *Output) browserTests(root, testRoot, parent string, s playwrightSuite) error {
	for _, spec := range s.Specs {
		rel := Rel(root, filepath.Join(testRoot, filepath.FromSlash(spec.File)))
		name := strings.TrimPrefix(parent+" > "+spec.Title, " > ")
		for _, t := range spec.Tests {
			if t.Status != "unexpected" && t.Status != "flaky" {
				continue
			}
			message := ""
			for _, r := range t.Results {
				if r.Error != nil && message == "" {
					message = plainError(r.Error.Message)
				}
			}
			where := name
			if t.Project != "" {
				where += " [" + t.Project + "]"
			}
			switch {
			case strings.Contains(message, playwrightNoBrowser):
				return errors.New("the browsers of Playwright are not installed: run npx playwright install in the project")
			case strings.Contains(message, playwrightNoReference):
				o.unanalyzed(rel, spec.Line, "no reference image for this system: "+where)
				continue
			}
			f := RawFinding{
				RuleID: "playwright.failed", Title: "Browser test fails: " + where, Description: message, Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: spec.Line, ControlID: "RG-09.C4", Fingerprint: "playwright:" + rel + ":" + where, Recommendation: "Fix the page, or the test if the behavior changed on purpose.",
			}
			if t.Status == "flaky" {
				f.RuleID, f.Title, f.Severity = "playwright.unstable", "Browser test fails then passes: "+where, model.SeverityLow
				f.Recommendation = "Find what the test does not wait for: an unstable test hides real failures."
			}
			o.Findings = append(o.Findings, f)
		}
	}
	for _, child := range s.Suites {
		if err := o.browserTests(root, testRoot, parent+" > "+child.Title, child); err != nil {
			return err
		}
	}
	return nil
}

func plainError(message string) string {
	return firstLine(strings.Join(strings.Fields(ansiColor.ReplaceAllString(message, "")), " "))
}
