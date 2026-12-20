package tools

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type pitestAdapter struct{}

func (pitestAdapter) Definition() Definition {
	return Definition{
		ID: "pitest", Name: "PIT (project version)", Kind: "external", Binary: "mvn", Homepage: "https://pitest.org",
		License: "Apache-2.0", Capabilities: []string{"mutation-testing"}, Platforms: allPlatforms,
		Install: []string{"install Maven 3 and a JDK, then add pitest-maven to the pom.xml of the project"}, Network: "Maven downloads the dependencies of the project when network=metadata",
		Risk: RiskExecProject, Timeout: mutationTimeout, Status: StatusTested, OutputFormat: "xml", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec and --mutation-tests: it builds a temporary copy of the project with Maven and runs its tests again for each change. Only for projects whose pom.xml configures pitest-maven. Gradle builds are not covered. The version shown is the version of Maven.",
	}
}

func (pitestAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupPitest, "no pom.xml configures pitest-maven")
}

type pitestReport struct {
	Mutations []struct {
		Detected bool   `xml:"detected,attr"`
		Status   string `xml:"status,attr"`
		File     string `xml:"sourceFile"`
		Class    string `xml:"mutatedClass"`
		Line     int    `xml:"lineNumber"`
		Change   string `xml:"description"`
	} `xml:"mutation"`
}

func (pitestAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if out, refused := mutationRefused(rc); refused {
		return out, nil
	}
	env := map[string]string{}
	if home, ok := os.LookupEnv("JAVA_HOME"); ok {
		env["JAVA_HOME"] = home
	}
	args := []string{"--batch-mode", "--no-transfer-progress", "--fail-at-end", "test-compile", "org.pitest:pitest-maven:mutationCoverage", "-DoutputFormats=XML", "-DtimestampedReports=false"}
	if rc.Offline() {
		args = append(args, "--offline")
	}
	combined := Output{Status: model.ExecOK}
	var summaries []string
	for i, pkg := range topDirs(configDirs(rc.Profile, discovery.GroupPitest)) {
		dir := filepath.Join(rc.TempDir, fmt.Sprintf("pitest-%d", i))
		if err := copyProject(ctx, filepath.Join(rc.Root, filepath.FromSlash(pkg)), dir); err != nil {
			return Output{}, err
		}
		out, err := run(ctx, rc, dir, env, args...)
		if err != nil || (out.Status != model.ExecOK && out.Status != model.ExecTimeout) {
			return out, err
		}
		mutants, raw, err := pitestMutants(rc.Root, pkg, dir)
		if err != nil {
			return failed(out, "unreadable PIT report: "+err.Error())
		}
		if len(mutants) == 0 && out.Status == model.ExecTimeout {
			return out, nil
		}
		combined.Command = out.Command
		combined.Raw = append(combined.Raw, raw...)
		pom := path.Join(pkg, "pom.xml")
		switch {
		case out.Status == model.ExecTimeout:
			combined.unanalyzed(pom, 0, "stopped at the time limit: some modules were not tested")
		case out.ExitCode != 0:
			combined.unanalyzed(pom, 0, "Maven: "+strings.ReplaceAll(mavenError(string(out.Raw)), dir+string(filepath.Separator), ""))
		case len(mutants) == 0:
			combined.unanalyzed(pom, 0, "PIT wrote no XML report: no test covers the code, or the outputFormats of the pom.xml lack XML")
		}
		if len(mutants) == 0 {
			continue
		}
		findings, noticed := mutationFindings("pitest", "RG-10.C7", mutants)
		combined.Findings = append(combined.Findings, findings...)
		summaries = append(summaries, fmt.Sprintf("%s: %d changes tested, %d noticed by the tests", displayDir(rc.Root, filepath.Join(rc.Root, filepath.FromSlash(pkg))), len(mutants), noticed))
	}
	combined.Reason = strings.Join(summaries, "; ")
	return combined.unlessAllFailed(len(summaries) > 0), nil
}

// topDirs drops the directories below another one of the list: Maven builds the modules from their parent.
func topDirs(dirs []string) []string {
	return slices.DeleteFunc(slices.Clone(dirs), func(d string) bool {
		return slices.ContainsFunc(dirs, func(up string) bool { return d != up && (up == "." || strings.HasPrefix(d, up+"/")) })
	})
}

// copySkipped holds caches and installs only: build output and vendor trees can be needed by the copied project.
var copySkipped = []string{".git", ".release-guard", "target", "node_modules", ".venv", "venv", "mutants", "coverage", ".cache", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox"}

func copyProject(ctx context.Context, from, to string, skip ...string) error {
	return filepath.WalkDir(from, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		switch {
		case e.IsDir() && (slices.Contains(copySkipped, e.Name()) || slices.Contains(skip, e.Name())) && rel != ".":
			return filepath.SkipDir
		case e.IsDir():
			return os.MkdirAll(dst, 0o700)
		case !e.Type().IsRegular():
			return nil
		}
		return streamFile(p, dst)
	})
}

func streamFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // a regular file found below the project
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // dst is below the temporary copy
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func pitestMutants(root, pkg, dir string) (mutants []mutant, raw []byte, err error) {
	err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.Name() != "mutations.xml" {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		module, _, built := strings.Cut("/"+filepath.ToSlash(rel), "/target/")
		if !built {
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // written by PIT in the temporary directory
		if err != nil {
			return err
		}
		var doc pitestReport
		if err := xml.Unmarshal(data, &doc); err != nil {
			return errors.Join(errors.New(rel), err)
		}
		raw = append(raw, data...)
		for _, m := range doc.Mutations {
			switch m.Status {
			case "NON_VIABLE", "RUN_ERROR", "NOT_STARTED", "STARTED":
				continue
			}
			mutants = append(mutants, mutant{file: javaSource(root, path.Join(pkg, module), m.Class, m.File), line: m.Line, change: m.Change, noticed: m.Detected})
		}
		return nil
	})
	return mutants, raw, err
}

func javaSource(root, module, class, file string) string {
	folder := strings.ReplaceAll(class[:max(strings.LastIndex(class, "."), 0)], ".", "/")
	for _, sources := range []string{"src/main/java", "src/main/kotlin"} {
		rel := path.Join(module, sources, folder, file)
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err == nil && info.Mode().IsRegular() {
			return rel
		}
	}
	return path.Join(module, folder, file)
}

func mavenError(output string) string {
	for line := range strings.Lines(output) {
		if text, ok := strings.CutPrefix(line, "[ERROR] "); ok && strings.TrimSpace(text) != "" {
			return strings.TrimSpace(text)
		}
	}
	return "the build failed"
}
