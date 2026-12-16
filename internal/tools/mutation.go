package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

const (
	mutationTimeout   = 30 * time.Minute
	mutationSample    = 30
	mutationTestsFail = 4
	maxChangeText     = 80
	strykerSandbox    = ".stryker-tmp"
)

// mutant is one change made to the code to see whether a test fails.
type mutant struct {
	file    string
	line    int
	change  string
	noticed bool
}

func mutationRefused(rc RunContext) (Output, bool) {
	switch {
	case !rc.Permissions.ExecProject:
		return execRefused(), true
	case !rc.Permissions.MutationTests:
		return Output{Status: model.ExecSkipped, Reason: "mutation tests take long and were not asked for; pass --allow-exec --mutation-tests"}, true
	}
	return Output{}, false
}

func mutationFindings(tool, control string, mutants []mutant) (out []RawFinding, noticed int) {
	var files []string
	tested, missed := map[string]int{}, map[string][]mutant{}
	for _, m := range mutants {
		if tested[m.file] == 0 {
			files = append(files, m.file)
		}
		tested[m.file]++
		if m.noticed {
			noticed++
			continue
		}
		missed[m.file] = append(missed[m.file], m)
	}
	for _, file := range files {
		list := missed[file]
		if len(list) == 0 {
			continue
		}
		var changes []string
		for _, m := range list[:min(len(list), maxListedNames)] {
			changes = append(changes, fmt.Sprintf("line %d: %s", m.line, m.change))
		}
		out = append(out, RawFinding{
			RuleID: tool + ".unnoticed-change", Title: fmt.Sprintf("Tests did not notice %d of %d changes made to %s", len(list), tested[file], path.Base(file)),
			Description: "The tests still pass after these changes to a copy of the code: " + strings.Join(changes, "; ") + ".",
			Severity:    model.SeverityLow, Confidence: model.ConfidenceMedium, Kind: model.KindDetected, Path: file, Line: list[0].line, ControlID: control,
			Fingerprint:    tool + ":unnoticed-change:" + file,
			Recommendation: "Add assertions that fail for these changes. Some changes do not alter the behavior and need no test.",
		})
	}
	return out, noticed
}

type cargoMutantsAdapter struct{}

func (cargoMutantsAdapter) Definition() Definition {
	return Definition{
		ID: "cargo-mutants", Name: "cargo-mutants", Kind: "external", Binary: "cargo-mutants", Homepage: "https://mutants.rs",
		License: "MIT", Capabilities: []string{"mutation-testing"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install cargo-mutants", "cargo install --locked cargo-mutants"}, Network: "downloads the crates of Cargo.lock when network=metadata",
		Risk: RiskExecProject, Timeout: mutationTimeout, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"mutants", "--version"},
		Notes: fmt.Sprintf("Requires --allow-exec and --mutation-tests: it builds the project and runs its tests once per change. Works on a copy in a temporary directory. Tests about %d changes per workspace, spread over the code; the project's .cargo/mutants.toml applies. Needs a committed Cargo.lock and tests that pass without git history.", mutationSample),
	}
}

func (cargoMutantsAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return rustApplicable(p)
}

func (cargoMutantsAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if out, refused := mutationRefused(rc); refused {
		return out, nil
	}
	var summaries []string
	combined, err := runCargo(ctx, rc, func(ctx context.Context, rc RunContext, dir string) (Output, error) {
		tmp, err := os.MkdirTemp(rc.TempDir, "mutants-")
		if err != nil {
			return Output{}, err
		}
		env := cargoEnv(rc)
		for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
			env[name] = tmp
		}
		listed, err := run(ctx, rc, dir, env, "mutants", "--workspace", "--list", "--json")
		if err != nil || listed.Status != model.ExecOK {
			return listed, err
		}
		var all []json.RawMessage
		if err := json.Unmarshal(listed.Raw, &all); err != nil || listed.ExitCode != 0 {
			return failed(listed, fmt.Sprintf("cargo-mutants exited with %d: %s", listed.ExitCode, listed.Reason))
		}
		if len(all) == 0 {
			return Output{Status: model.ExecOK, Command: listed.Command}, nil
		}
		shards := (len(all) + mutationSample - 1) / mutationSample
		out, err := run(ctx, rc, dir, env, "mutants", "--workspace", "--shard", fmt.Sprintf("0/%d", shards), "--sharding", "round-robin", "--cap-lints=true",
			"--cargo-arg=--locked", "--output", tmp, "--no-times", "--colors", "never")
		if err != nil || (out.Status != model.ExecOK && out.Status != model.ExecTimeout) {
			return out, err
		}
		if out.ExitCode == mutationTestsFail {
			return failed(out, "the tests of "+displayDir(rc.Root, dir)+" fail before any change")
		}
		report, readErr := os.ReadFile(filepath.Join(tmp, "mutants.out", "outcomes.json")) //nolint:gosec // written by cargo-mutants in the temporary directory
		mutants, parseErr := cargoMutants(rc.Root, dir, report)
		if err := errors.Join(readErr, parseErr); err != nil {
			if out.Status == model.ExecTimeout {
				return out, nil
			}
			return failed(out, fmt.Sprintf("cargo-mutants exited with %d: %s", out.ExitCode, firstLine(err.Error()+" "+string(out.Stderr))))
		}
		if len(mutants) == 0 {
			return out, nil
		}
		// The changes tested before the time limit are still a sample.
		out.Status, out.Raw = model.ExecOK, report
		noticed := 0
		out.Findings, noticed = mutationFindings("cargo-mutants", "RG-10.C5", mutants)
		summaries = append(summaries, fmt.Sprintf("%s: %d of %d possible changes tested, %d noticed by the tests", displayDir(rc.Root, dir), len(mutants), len(all), noticed))
		return out, nil
	})
	if combined.Status == model.ExecOK {
		combined.Reason = strings.Join(summaries, "; ")
	}
	return combined, err
}

func displayDir(root, dir string) string {
	if rel := Rel(root, dir); rel != "" && rel != "." {
		return rel
	}
	return "project root"
}

func cargoMutants(root, dir string, report []byte) ([]mutant, error) {
	var doc struct {
		Outcomes []struct {
			Scenario json.RawMessage `json:"scenario"`
			Summary  string          `json:"summary"`
		} `json:"outcomes"`
	}
	if err := json.Unmarshal(report, &doc); err != nil {
		return nil, err
	}
	var out []mutant
	for _, o := range doc.Outcomes {
		var scenario struct {
			Mutant struct {
				Name string `json:"name"`
				File string `json:"file"`
				Span struct {
					Start struct {
						Line int `json:"line"`
					} `json:"start"`
				} `json:"span"`
			} `json:"Mutant"`
		}
		// The first outcome is the unchanged code, whose scenario is a plain text.
		if json.Unmarshal(o.Scenario, &scenario) != nil {
			continue
		}
		noticed := o.Summary == "CaughtMutant" || o.Summary == "Timeout"
		if !noticed && o.Summary != "MissedMutant" {
			continue
		}
		m := scenario.Mutant
		_, change, _ := strings.Cut(m.Name, ": ")
		out = append(out, mutant{Rel(root, filepath.Join(dir, filepath.FromSlash(m.File))), m.Span.Start.Line, change, noticed})
	}
	return out, nil
}

type strykerAdapter struct{}

func (strykerAdapter) Definition() Definition {
	return Definition{
		ID: "stryker", Name: "StrykerJS (project version)", Kind: "external", Binary: "node", Homepage: "https://stryker-mutator.io",
		License: "Apache-2.0", Capabilities: []string{"mutation-testing"}, Platforms: allPlatforms,
		Install: []string{"install Node.js, then the npm dependencies of the project"}, Network: "none",
		Risk: RiskExecProject, Timeout: mutationTimeout, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec and --mutation-tests: it runs the Stryker found in the project's node_modules, with the project's configuration, which is a program. Release Guard keeps the report local, whatever the project configures: the dashboard reporter would send the source code to a service. The sources are never changed in place. There is no sample: the project chooses the files with mutate, and a large project can exceed the time limit (--timeout). On Windows, needs the right to create symbolic links. The version shown is the version of Node.js.",
	}
}

func (strykerAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupStryker, "no Stryker configuration")
}

const strykerWrapper = `import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const file = %s;
const base = file.endsWith('.json') ? JSON.parse(readFileSync(file, 'utf8')) : (await import(pathToFileURL(file).href)).default;
export default { ...base, ...%s };
`

func (strykerAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if out, refused := mutationRefused(rc); refused {
		return out, nil
	}
	combined := Output{Status: model.ExecOK}
	var summaries []string
	var evidence []any
	for i, pkg := range configDirs(rc.Profile, discovery.GroupStryker) {
		dir := filepath.Join(rc.Root, filepath.FromSlash(pkg))
		script := nodeScript(rc.Root, dir, "@stryker-mutator/core/bin/stryker.js")
		if script == "" {
			return Output{Status: model.ExecNoInput, Reason: "Stryker is configured but not installed in " + displayDir(rc.Root, dir)}, nil
		}
		tmp := filepath.Join(rc.TempDir, fmt.Sprintf("stryker-%d", i))
		if err := os.MkdirAll(tmp, 0o700); err != nil {
			return Output{}, err
		}
		report, wrapper := filepath.Join(tmp, "mutation.json"), filepath.Join(tmp, "stryker.mjs")
		around, err := linkedCopy(rc.Root, pkg, filepath.Join(tmp, "project"))
		if err != nil {
			return Output{}, err
		}
		file, _ := json.Marshal(filepath.Join(rc.Root, filepath.FromSlash(configFile(rc.Profile, discovery.GroupStryker, pkg))))
		settings, _ := json.Marshal(map[string]any{
			"reporters": []string{"json"}, "jsonReporter": map[string]string{"fileName": report}, "inPlace": false, "incremental": false,
			"tempDirName": filepath.Join(around, strykerSandbox), "fileLogLevel": "off", "allowConsoleColors": false, "thresholds": map[string]any{"high": 80, "low": 60, "break": nil},
		})
		if err := os.WriteFile(wrapper, fmt.Appendf(nil, strykerWrapper, file, settings), 0o600); err != nil {
			return Output{}, err
		}
		out, err := run(ctx, rc, dir, nil, script, "run", wrapper)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		data, readErr := os.ReadFile(report) //nolint:gosec // written by Stryker in the temporary directory
		kept, mutants, parseErr := strykerMutants(rc.Root, dir, data)
		if err := errors.Join(readErr, parseErr); err != nil || out.ExitCode != 0 {
			return failed(out, fmt.Sprintf("stryker in %s exited with %d: %s", displayDir(rc.Root, dir), out.ExitCode, strykerError(string(out.Raw)+string(out.Stderr))))
		}
		findings, noticed := mutationFindings("stryker", "RG-10.C6", mutants)
		evidence = append(evidence, kept)
		combined.Command = out.Command
		combined.Findings = append(combined.Findings, findings...)
		summaries = append(summaries, fmt.Sprintf("%s: %d changes tested, %d noticed by the tests", displayDir(rc.Root, dir), len(mutants), noticed))
	}
	combined.Raw, _ = json.MarshalIndent(evidence, "", "  ")
	combined.Reason = strings.Join(summaries, "; ")
	return combined, nil
}

// linkedCopy makes folders outside the project that look like the path to a package, with links to the real files.
// Stryker expects its sandbox inside the package: the code in it finds node_modules and shared settings in the folders above.
func linkedCopy(root, pkg, to string) (string, error) {
	from := root
	steps := strings.Split(path.Clean(pkg), "/")
	if path.Clean(pkg) == "." {
		steps = nil
	}
	for i := 0; ; i++ {
		if err := os.MkdirAll(to, 0o700); err != nil {
			return "", err
		}
		entries, err := os.ReadDir(from)
		if err != nil {
			return "", err
		}
		for _, e := range entries {
			if e.Name() == strykerSandbox || e.Name() == ".git" || (i < len(steps) && e.Name() == steps[i]) {
				continue
			}
			if err := os.Symlink(filepath.Join(from, e.Name()), filepath.Join(to, e.Name())); err != nil {
				return "", err
			}
		}
		if i == len(steps) {
			return to, nil
		}
		from, to = filepath.Join(from, steps[i]), filepath.Join(to, steps[i])
	}
}

func strykerError(text string) string {
	for line := range strings.Lines(text) {
		if _, message, ok := strings.Cut(line, " ERROR "); ok {
			return firstLine(message)
		}
	}
	return "no error message"
}

// strykerReport leaves out the source code that the report of Stryker embeds.
type strykerReport struct {
	Files map[string]struct {
		Mutants []struct {
			Mutator     string `json:"mutatorName"`
			Replacement string `json:"replacement"`
			Status      string `json:"status"`
			Location    struct {
				Start struct {
					Line int `json:"line"`
				} `json:"start"`
			} `json:"location"`
		} `json:"mutants"`
	} `json:"files"`
}

func strykerMutants(root, dir string, data []byte) (strykerReport, []mutant, error) {
	var doc strykerReport
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, nil, err
	}
	if doc.Files == nil {
		return doc, nil, errors.New("no files in the report")
	}
	var out []mutant
	for _, file := range slices.Sorted(maps.Keys(doc.Files)) {
		for _, m := range doc.Files[file].Mutants {
			switch m.Status {
			case "Killed", "Timeout", "Survived", "NoCoverage":
				change := m.Mutator + " to " + strings.Join(strings.Fields(m.Replacement), " ")
				if len(change) > maxChangeText {
					change = strings.ToValidUTF8(change[:maxChangeText], "") + "..."
				}
				out = append(out, mutant{Rel(root, filepath.Join(dir, filepath.FromSlash(file))), m.Location.Start.Line, change, m.Status == "Killed" || m.Status == "Timeout"})
			}
		}
	}
	return doc, out, nil
}
