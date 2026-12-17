package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type mypyAdapter struct{}

func (mypyAdapter) Definition() Definition {
	return Definition{
		ID: "mypy", Name: "mypy", Kind: "external", Binary: "mypy", Homepage: "https://mypy-lang.org",
		License: "MIT", Capabilities: []string{"python-types"}, Platforms: allPlatforms,
		Install: []string{"pipx install mypy", "uv tool install mypy"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Reads a copy that holds only the Python files, so the project's mypy settings, which can load plugins, are ignored. Third-party packages are not resolved and functions without type annotations are not checked. \"mypy:\" comments are honored.",
	}
}

func (mypyAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "python", "no Python files")
}

const (
	mypyTypeErrors  = 1
	mypyBlocked     = 2
	mypyMaxAttempts = 10
)

type mypyMessage struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Message  string `json:"message"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
}

func (mypyAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	dir := filepath.Join(rc.TempDir, "mypy")
	original := map[string]string{}
	for _, f := range sourceFiles(rc.Profile, ".py", ".pyi") {
		name := moduleFile(f)
		original[name] = f
		if err := mirrorAs(rc.Root, dir, f, name); err != nil {
			return Output{}, err
		}
	}
	args := []string{"--config-file=", "--no-site-packages", "--ignore-missing-imports", "--explicit-package-bases",
		"--cache-dir=" + filepath.Join(rc.TempDir, "mypy-cache"), "--no-error-summary", "--output=json", "."}
	var broken []model.FileIssue
	// One broken file, or one named like a standard module, stops mypy: each attempt leaves out the files the previous one refused.
	for range mypyMaxAttempts {
		if len(original) == len(broken) {
			return Output{Status: model.ExecOK, Unanalyzed: broken}, nil
		}
		out, err := run(ctx, rc, dir, map[string]string{"MYPYPATH": dir}, args...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		messages, err := parseMypy(out.Raw)
		if err != nil || out.ExitCode > mypyBlocked || (out.ExitCode != 0 && len(messages) == 0) {
			return failed(out, fmt.Sprintf("mypy exited with %d: %s", out.ExitCode, firstLine(string(out.Raw)+string(out.Stderr))))
		}
		if out.ExitCode == mypyBlocked {
			found := false
			for _, m := range messages {
				name := filepath.ToSlash(m.File)
				if os.Remove(filepath.Join(dir, filepath.FromSlash(name))) != nil {
					continue
				}
				found = true
				reason := m.Message
				if m.Code == "syntax" {
					reason = "syntax error: " + reason
				}
				broken = append(broken, model.FileIssue{Path: original[name], Line: max(m.Line, 0), Reason: reason})
			}
			if !found {
				return failed(out, "mypy: "+messages[0].File+": "+messages[0].Message)
			}
			continue
		}
		out.Unanalyzed = broken
		for _, m := range messages {
			if m.Severity != "error" || m.Code == "var-annotated" {
				continue
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "mypy." + m.Code, Title: firstSentence(m.Message), Description: m.Message,
				Severity: model.SeverityLow, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
				Path: original[filepath.ToSlash(m.File)], Line: m.Line, Column: m.Column + 1, ControlID: "RG-02.C15",
				Recommendation: "Fix the type error or the annotation. See https://mypy.readthedocs.io/en/stable/error_code_list.html",
			})
		}
		return out, nil
	}
	return Output{Status: model.ExecFailed, Reason: "mypy still refuses some files", Unanalyzed: broken}, nil
}

var notInModuleName = regexp.MustCompile(`[^A-Za-z0-9_/]`)

// moduleFile gives every file an importable path: mypy skips hidden directories, and takes two files under names such as my-service for one module.
func moduleFile(rel string) string {
	ext := path.Ext(rel)
	return notInModuleName.ReplaceAllStringFunc(strings.TrimSuffix(rel, ext), func(c string) string { return fmt.Sprintf("_%x", c) }) + ext
}

func parseMypy(raw []byte) ([]mypyMessage, error) {
	var out []mypyMessage
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m mypyMessage
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, err
		}
		m.File = strings.TrimPrefix(m.File, "./")
		out = append(out, m)
	}
	return out, nil
}

type mypyProjectAdapter struct{}

func (mypyProjectAdapter) Definition() Definition {
	return Definition{
		ID: "mypy-project", Name: "mypy (project version and settings)", Kind: "external", Binary: "python3", Homepage: "https://mypy-lang.org",
		License: "MIT", Capabilities: []string{"python-types"}, Platforms: allPlatforms,
		Install: []string{"add mypy, and plugins such as django-stubs, to the development dependencies of the project, installed in .venv or venv"}, Network: "whatever the plugins of the project do",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: runs the mypy of the project's .venv or venv with its settings and plugins (django-stubs, pydantic), which load the code of the project. Finds what the plain mypy check cannot: wrong fields of Django models, third-party types. The version shown is the version of the system Python.",
	}
}

func (mypyProjectAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupMypyConfig, "no mypy settings in the project")
}

func (mypyProjectAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	for i, pkg := range configDirs(rc.Profile, discovery.GroupMypyConfig) {
		dir := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		config := configFile(rc.Profile, discovery.GroupMypyConfig, pkg)
		python := projectPython(rc.Root, dir)
		if python == "" {
			combined.unanalyzed(config, 0, "no .venv or venv: install the development dependencies first")
			continue
		}
		rc.Binary = python
		out, err := run(ctx, rc, dir, nil, "-m", "mypy", "--config-file="+filepath.Base(config), "--cache-dir="+filepath.Join(rc.TempDir, fmt.Sprintf("mypy-%d", i)),
			"--no-error-summary", "--output=json", ".")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		messages, parseErr := parseMypy(out.Raw)
		text := strings.TrimSpace(string(out.Stderr) + "\n" + string(out.Raw))
		switch {
		case strings.Contains(text, "No module named mypy"):
			combined.unanalyzed(config, 0, "mypy is not installed in the environment of the project")
			continue
		case parseErr != nil || out.ExitCode > mypyBlocked || (out.ExitCode != 0 && len(messages) == 0):
			combined.unanalyzed(config, 0, "mypy failed: "+lastText(text))
			continue
		}
		ran = true
		combined.Command = out.Command
		combined.Raw = append(combined.Raw, out.Raw...)
		for _, m := range messages {
			rel := path.Join(pkg, filepath.ToSlash(m.File))
			switch {
			case out.ExitCode == mypyBlocked || m.Code == "syntax":
				combined.unanalyzed(rel, max(m.Line, 0), m.Message)
			case m.Severity == "error" && m.Code != "var-annotated":
				combined.Findings = append(combined.Findings, RawFinding{
					RuleID: "mypy-project." + m.Code, Title: firstSentence(m.Message), Description: m.Message, Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
					Path: rel, Line: m.Line, Column: m.Column + 1, ControlID: "RG-02.C22",
					Recommendation: "Fix the type error or the annotation. See https://mypy.readthedocs.io/en/stable/error_code_list.html",
				})
			}
		}
	}
	return combined.unlessAllFailed(ran), nil
}
