package tools

import (
	"context"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type spotbugsAdapter struct{}

func (spotbugsAdapter) Definition() Definition {
	return Definition{
		ID: "spotbugs", Name: "SpotBugs + Find Security Bugs", Kind: "external", Binary: "spotbugs", Homepage: "https://spotbugs.github.io",
		License: "LGPL-2.1 AND LGPL-3.0", Capabilities: []string{"java-bugs", "sast"}, Platforms: allPlatforms,
		Install: []string{"download SpotBugs from https://github.com/spotbugs/spotbugs/releases (needs Java)", "download findsecbugs-cli from https://github.com/find-sec-bugs/find-sec-bugs/releases and put its folder in PATH"}, Network: "none",
		Risk: RiskPassive, Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "xml", OnError: "control marked ERROR", VersionArgs: []string{"-version"},
		Notes: "Reads the classes of the last Maven or Gradle build and never builds the project: without classes the controls are not executed, and sources changed since the build are listed as not analyzed. Reports correctness, concurrency and security bugs in Java main code. The project's libraries are not read. @SuppressFBWarnings is honored.",
	}
}

func (spotbugsAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return pmdAdapter{}.Applicable(p)
}

const (
	findSecBugsJar     = "findsecbugs-plugin-*.jar"
	spotbugsPlugin     = "com.h3xstream.findsecbugs"
	spotbugsCategories = "CORRECTNESS,MT_CORRECTNESS,SECURITY"
	spotbugsExitFlags  = 1 | 2 | 4
	mainJava           = "src/main/java/"
)

var (
	classDirs    = []string{"target/classes", "build/classes/java/main"}
	invalidClass = regexp.MustCompile(`^Invalid class resource (.+\.class) in (.+):.+\.class$`)
)

type spotbugsReport struct {
	Version string `xml:"version,attr"`
	Plugins []struct {
		ID string `xml:"id,attr"`
	} `xml:"Project>Plugin"`
	Bugs []struct {
		Type     string           `xml:"type,attr"`
		Category string           `xml:"category,attr"`
		Priority int              `xml:"priority,attr"`
		CWE      string           `xml:"cweid,attr"`
		Short    string           `xml:"ShortMessage"`
		Long     string           `xml:"LongMessage"`
		Class    spotbugsSource   `xml:"Class>SourceLine"`
		Method   spotbugsSource   `xml:"Method>SourceLine"`
		Lines    []spotbugsSource `xml:"SourceLine"`
	} `xml:"BugInstance"`
	Errors []string `xml:"Errors>Error>ErrorMessage"`
}

type spotbugsSource struct {
	Path  string `xml:"sourcepath,attr"`
	Start int    `xml:"start,attr"`
	End   int    `xml:"end,attr"`
}

func (spotbugsAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	var modules []string
	for _, c := range rc.Profile.Components {
		if p := path.Clean(c.Path); c.Ecosystem == "maven" && !isIgnoredPath(p) && !slices.Contains(modules, p) {
			modules = append(modules, p)
		}
	}
	compiled := map[string]string{}
	var inputs []string
	linked := Output{}
	for _, m := range modules {
		for _, d := range classDirs {
			dir := filepath.Join(rc.Root, filepath.FromSlash(m), filepath.FromSlash(d))
			if fi, err := os.Lstat(dir); err == nil && fi.IsDir() && insideRoot(rc.Root, dir) {
				if hasLink(dir) {
					linked.unanalyzed(path.Join(m, d), 0, "the class folder contains a link, which SpotBugs would follow outside the project")
					break
				}
				compiled[m] = dir
				inputs = append(inputs, dir)
				break
			}
		}
	}
	if len(inputs) == 0 && len(linked.Unanalyzed) > 0 {
		return Output{Status: model.ExecNoInput, Reason: linked.Unanalyzed[0].Reason, Unanalyzed: linked.Unanalyzed}, nil
	}
	if len(inputs) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no compiled classes in target/classes or build/classes/java/main: build the project first"}, nil
	}
	plugin := findSecBugs(rc.Binary)
	if plugin == "" {
		return Output{Status: model.ExecFailed, Reason: "the Find Security Bugs plugin was not found: put the findsecbugs-cli folder in PATH"}, nil
	}
	report := filepath.Join(rc.TempDir, "spotbugs.xml")
	args := append([]string{"-textui", "-quiet", "-exitcode", "-bugCategories", spotbugsCategories, "-pluginList", plugin, "-xml:withMessages=" + report}, inputs...)
	out, err := run(ctx, rc, rc.TempDir, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	data, readErr := os.ReadFile(report) //nolint:gosec // written by SpotBugs in the temporary directory
	var doc spotbugsReport
	if readErr != nil || xml.Unmarshal(data, &doc) != nil || doc.Version == "" || out.ExitCode&^spotbugsExitFlags != 0 {
		return failed(out, fmt.Sprintf("spotbugs exited with %d: %s", out.ExitCode, firstLine(string(out.Stderr))))
	}
	if len(doc.Plugins) == 0 || doc.Plugins[0].ID != spotbugsPlugin {
		return failed(out, "spotbugs did not load the Find Security Bugs plugin")
	}
	out.Raw = data
	out.Unanalyzed = append(out.Unanalyzed, linked.Unanalyzed...)

	sources := map[string]string{}
	for _, f := range sourceFiles(rc.Profile, ".java") {
		i := strings.LastIndex("/"+f, "/"+mainJava)
		if i < 0 {
			continue
		}
		name := f[i+len(mainJava):]
		sources[name] = f
		if base := path.Base(f); base == "package-info.java" || base == "module-info.java" {
			continue
		}
		if reason := staleClass(compiled[closestDir(modules, f)], name, filepath.Join(rc.Root, filepath.FromSlash(f))); reason != "" {
			out.unanalyzed(f, 0, reason)
		}
	}
	for _, e := range slices.Compact(slices.Sorted(slices.Values(doc.Errors))) {
		if m := invalidClass.FindStringSubmatch(e); m != nil {
			out.unanalyzed(Rel(rc.Root, filepath.Join(m[2], m[1])), 0, "not a class file this SpotBugs can read")
		} else {
			out.unanalyzed(Rel(rc.Root, inputs[0]), 0, firstLine(e))
		}
	}
	for _, b := range doc.Bugs {
		at := b.Class
		if b.Method.Start > 0 {
			at = b.Method
		}
		if len(b.Lines) > 0 && b.Lines[0].Start > 0 {
			at = b.Lines[0]
		}
		rel, known := sources[at.Path]
		if !known || strings.HasSuffix(b.Type, "_ENDPOINT") {
			continue
		}
		title := b.Short
		if strings.Contains(title, "{") {
			title = firstSentence(b.Long)
		}
		f := RawFinding{
			RuleID: "spotbugs." + b.Type, Title: title, Description: b.Long, Severity: model.SeverityLow, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: rel, Line: at.Start, EndLine: at.End, ControlID: "RG-02.C18", Recommendation: "Review the code path. See https://spotbugs.readthedocs.io/en/stable/bugDescriptions.html",
		}
		if b.Category != "MT_CORRECTNESS" && b.Priority == 1 {
			f.Severity = model.SeverityMedium
		}
		if b.Category == "SECURITY" {
			f.ControlID, f.Recommendation = "RG-05.C6", "Check whether untrusted input reaches this call. See https://find-sec-bugs.github.io/bugs.htm"
			if b.Priority > 1 {
				f.Confidence = model.ConfidenceLow
			}
		}
		if b.CWE != "" {
			f.CWE = []string{"CWE-" + b.CWE}
			f.References = cweRefs(f.CWE)
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}

func hasLink(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil || e.Type()&fs.ModeSymlink != 0 {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func insideRoot(root, dir string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realRoot, realDir)
	return err == nil && filepath.IsLocal(rel)
}

func staleClass(classes, name, source string) string {
	if classes == "" {
		return "its module is not compiled"
	}
	class, err := os.Stat(filepath.Join(classes, filepath.FromSlash(strings.TrimSuffix(name, ".java")+".class")))
	if err != nil {
		return "no compiled class with this name"
	}
	if src, err := os.Stat(source); err != nil || src.ModTime().After(class.ModTime()) {
		return "changed since the last build"
	}
	return ""
}

// findSecBugs returns the plugin next to SpotBugs or in a PATH folder. Relative PATH entries are skipped: a plugin is a program, and they could point into the audited project.
func findSecBugs(spotbugs string) string {
	patterns := []string{filepath.Join(filepath.Dir(filepath.Dir(realPath(spotbugs))), "plugin", findSecBugsJar)}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.IsAbs(dir) {
			patterns = append(patterns, filepath.Join(dir, "lib", findSecBugsJar))
		}
	}
	for _, p := range patterns {
		if found, err := filepath.Glob(p); err == nil && len(found) > 0 {
			return found[len(found)-1]
		}
	}
	return ""
}

func realPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	return p
}
