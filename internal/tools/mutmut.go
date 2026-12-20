package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type mutmutAdapter struct{}

func (mutmutAdapter) Definition() Definition {
	return Definition{
		ID: "mutmut", Name: "mutmut (project version)", Kind: "external", Binary: "python3", Homepage: "https://github.com/boxed/mutmut",
		License: "BSD-3-Clause", Capabilities: []string{"mutation-testing"}, Platforms: []string{"linux", "darwin"},
		Install: []string{"add mutmut 3 to the development dependencies of the project, installed in .venv or venv"}, Network: "whatever the tests of the project do",
		Risk: RiskExecProject, Timeout: mutationTimeout, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec and --mutation-tests: it runs the tests of the project again for each change, on a temporary copy, with the mutmut found in its .venv or venv. Only for projects that configure mutmut. The version shown is the version of the system Python.",
	}
}

func (mutmutAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupMutmut, "mutmut is not configured")
}

type mutmutResults struct {
	ExitCodes map[string]*int  `json:"exit_code_by_key"`
	Spans     map[string][]int `json:"source_span_by_key"`
}

func (mutmutAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if out, refused := mutationRefused(rc); refused {
		return out, nil
	}
	combined := Output{Status: model.ExecOK}
	var summaries []string
	for i, pkg := range configDirs(rc.Profile, discovery.GroupMutmut) {
		config := configFile(rc.Profile, discovery.GroupMutmut, pkg)
		from := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		python := projectPython(rc.Root, from)
		if python == "" {
			combined.unanalyzed(config, 0, "no .venv or venv with mutmut: install the development dependencies first")
			continue
		}
		rc.Binary = python
		dir := filepath.Join(rc.TempDir, fmt.Sprintf("mutmut-%d", i))
		if err := copyProject(ctx, from, dir); err != nil {
			return Output{}, err
		}
		out, err := run(ctx, rc, dir, nil, "-m", "mutmut", "run")
		if err != nil || (out.Status != model.ExecOK && out.Status != model.ExecTimeout) {
			return out, err
		}
		combined.Command = out.Command
		mutants, keys, raw, err := mutmutMutants(pkg, filepath.Join(dir, "mutants"))
		if err != nil {
			return failed(out, "unreadable mutmut results: "+err.Error())
		}
		combined.Raw = append(combined.Raw, raw...)
		if len(mutants) == 0 {
			if out.Status == model.ExecTimeout {
				return out, nil
			}
			combined.unanalyzed(config, 0, fmt.Sprintf("mutmut tested no change (exit %d): %s", out.ExitCode, lastText(string(out.Raw)+"\n"+string(out.Stderr))))
			continue
		}
		if out.Status == model.ExecTimeout {
			combined.unanalyzed(config, 0, "stopped at the time limit: some changes were not tested")
		}
		listed := map[string]int{}
		for j := range mutants {
			m := &mutants[j]
			if m.noticed || listed[m.file] == maxListedNames {
				continue
			}
			listed[m.file]++
			m.change = "changed"
			if shown, err := run(ctx, rc, dir, nil, "-m", "mutmut", "show", keys[j]); err == nil {
				m.change = changedText(string(shown.Raw))
			}
		}
		findings, noticed := mutationFindings("mutmut", "RG-10.C8", mutants)
		combined.Findings = append(combined.Findings, findings...)
		summaries = append(summaries, fmt.Sprintf("%s: %d changes tested, %d noticed by the tests", displayDir(rc.Root, from), len(mutants), noticed))
	}
	combined.Reason = strings.Join(summaries, "; ")
	return combined.unlessAllFailed(len(summaries) > 0), nil
}

// mutmutMutants reads one file of results per source file. The exit codes are those of the tests, or of mutmut itself above 32.
func mutmutMutants(pkg, dir string) (mutants []mutant, names []string, raw []byte, err error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, nil, nil, nil //nolint:nilerr // mutmut stopped before it made changes
	}
	err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".py.meta") {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // written by mutmut in the temporary directory
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, strings.TrimSuffix(p, ".meta"))
		if err != nil {
			return err
		}
		var doc mutmutResults
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		raw = append(raw, data...)
		var keys []string
		for key, code := range doc.ExitCodes {
			if code != nil && !slices.Contains([]int{mutmutSkipped, mutmutSuspicious, mutmutBadType}, *code) {
				keys = append(keys, key)
			}
		}
		slices.SortFunc(keys, func(a, b string) int {
			if len(a) != len(b) {
				return len(a) - len(b)
			}
			return strings.Compare(a, b)
		})
		for _, key := range keys {
			m := mutant{file: path.Join(pkg, filepath.ToSlash(rel)), noticed: !slices.Contains([]int{0, pytestNoTests, mutmutNoTests}, *doc.ExitCodes[key])}
			if span := doc.Spans[key]; len(span) > 0 {
				m.line = span[0]
			}
			mutants, names = append(mutants, m), append(names, key)
		}
		return nil
	})
	return mutants, names, raw, err
}

const (
	pytestNoTests    = 5
	mutmutNoTests    = 33
	mutmutSkipped    = 34
	mutmutSuspicious = 35
	mutmutBadType    = 37
)

func changedText(diff string) string {
	for line := range strings.Lines(diff) {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			text := strings.TrimSpace(line[1:])
			if len(text) > maxChangeText {
				text = strings.ToValidUTF8(text[:maxChangeText], "") + "..."
			}
			return "became " + text
		}
	}
	return "changed"
}

func lastText(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return firstLine(lines[len(lines)-1])
}
