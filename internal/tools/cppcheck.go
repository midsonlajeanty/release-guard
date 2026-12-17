package tools

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

var cppcheckBroken = []string{"syntaxError", "unknownMacro", "preprocessorErrorDirective", "internalAstError", "cppcheckError", "internalError"}

type cppcheckAdapter struct{}

func (cppcheckAdapter) Definition() Definition {
	return Definition{
		ID: "cppcheck", Name: "Cppcheck", Kind: "external", Binary: "cppcheck", Homepage: "https://cppcheck.sourceforge.io",
		License: "GPL-3.0", Capabilities: []string{"c-cpp-analysis"}, Platforms: allPlatforms,
		Install: []string{"apt install cppcheck", "brew install cppcheck", "https://cppcheck.sourceforge.io"}, Network: "none",
		Risk: RiskPassive, Timeout: 20 * time.Minute, Status: StatusTested, OutputFormat: "xml", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Checks the C and C++ files for likely bugs: buffer overruns, leaks, uninitialized variables, null pointers. Headers are read through the files that include them. Without the include paths and macros of the build, some code is skipped; those files are reported.",
	}
}

func (cppcheckAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupCpp, "no C or C++ files")
}

func (cppcheckAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	var files []string
	for _, f := range rc.Profile.FilesOf(discovery.GroupCpp) {
		if !isIgnoredPath(f) && !discovery.Excluded(f, rc.Exclude) && !strings.HasPrefix(filepath.Ext(f), ".h") {
			files = append(files, filepath.FromSlash(f))
		}
	}
	if len(files) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "only header files"}, nil
	}
	list := filepath.Join(rc.TempDir, "files.txt")
	if err := os.WriteFile(list, []byte(strings.Join(files, "\n")+"\n"), 0o600); err != nil {
		return Output{}, err
	}
	report := filepath.Join(rc.TempDir, "cppcheck.xml")
	out, err := run(ctx, rc, rc.Root, nil, "--enable=warning,portability", "--xml", "--xml-version=2", "--output-file="+report, "--suppress=missingIncludeSystem",
		"--quiet", fmt.Sprintf("-j%d", runtime.NumCPU()), "--file-list="+list, "--cppcheck-build-dir="+rc.TempDir)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	data, readErr := os.ReadFile(report) //nolint:gosec // written by cppcheck in the temporary directory
	var doc struct {
		Version struct {
			Value string `xml:"version,attr"`
		} `xml:"cppcheck"`
		Errors []struct {
			ID        string `xml:"id,attr"`
			Severity  string `xml:"severity,attr"`
			Message   string `xml:"verbose,attr"`
			CWE       string `xml:"cwe,attr"`
			Locations []struct {
				File   string `xml:"file,attr"`
				Line   int    `xml:"line,attr"`
				Column int    `xml:"column,attr"`
			} `xml:"location"`
		} `xml:"errors>error"`
	}
	if readErr != nil || xml.Unmarshal(data, &doc) != nil || doc.Version.Value == "" || out.ExitCode != 0 {
		return failed(out, fmt.Sprintf("cppcheck exited with %d: %s", out.ExitCode, lastText(string(out.Raw)+"\n"+string(out.Stderr))))
	}
	out.Raw = data
	for _, e := range doc.Errors {
		if len(e.Locations) == 0 {
			continue
		}
		at := e.Locations[0]
		rel := Rel(rc.Root, filepath.Join(rc.Root, at.File))
		if slices.Contains(cppcheckBroken, e.ID) {
			out.unanalyzed(rel, at.Line, firstLine(e.Message))
			continue
		}
		severity := model.SeverityLow
		if e.Severity == "error" {
			severity = model.SeverityMedium
		}
		var cwes []string
		if e.CWE != "" {
			cwes = []string{"CWE-" + e.CWE}
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "cppcheck." + e.ID, Title: firstSentence(e.Message), Description: e.Message, Severity: severity, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: rel, Line: at.Line, Column: at.Column, ControlID: "RG-02.C26", CWE: cwes, References: cweRefs(cwes),
			Recommendation: "See https://sourceforge.net/p/cppcheck/wiki/ListOfChecks/ for " + e.ID + ".",
		})
	}
	return out, nil
}
