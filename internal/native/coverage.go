package native

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

const (
	coverageMaxReport   = 256 << 20
	coverageMinLines    = 10
	coverageMaxFindings = 50
)

type coverage struct{}

// fileCoverage counts lines, or statements for Go, of one source file.
type fileCoverage struct{ covered, total int }

func (coverage) Definition() tools.Definition {
	return define("rg-coverage", "Release Guard coverage report reader", []string{"test-coverage"}, tools.StatusTested,
		"Needs --coverage with a report the tests wrote: Cobertura (pytest-cov, coverage.py, PHPUnit), LCOV (Jest, Vitest, c8), JaCoCo XML or a Go cover profile. Reports found in the repository are never read: a committed report proves nothing. Lists the source files that no test runs; the overall figure is shown, not judged.")
}

func (coverage) Applicable(p model.ProjectProfile) (bool, string) {
	if !p.Has(tools.TraitCoverage) {
		return false, "no --coverage"
	}
	return true, ""
}

func (coverage) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	index, err := projectFiles(rc.Root)
	if err != nil {
		return tools.Output{}, err
	}
	var findings []tools.RawFinding
	var unchecked []model.FileIssue
	var summaries []string
	for _, report := range rc.Options.Coverage {
		if err := ctx.Err(); err != nil {
			return tools.Output{}, err
		}
		name := filepath.Base(report)
		info, err := os.Stat(report)
		if err != nil || !info.Mode().IsRegular() || info.Size() > coverageMaxReport {
			return tools.Output{Status: model.ExecFailed, Reason: name + ": not a readable report"}, nil
		}
		data, err := os.ReadFile(report) //nolint:gosec // named by the user with --coverage
		if err != nil {
			return tools.Output{}, err
		}
		files, err := parseCoverage(data)
		if err != nil {
			return tools.Output{Status: model.ExecFailed, Reason: name + ": " + err.Error()}, nil
		}
		matched, missing, newer := map[string]fileCoverage{}, 0, ""
		for p, c := range files {
			rel := index.find(rc.Root, filepath.Dir(report), p)
			if rel == "" {
				missing++
				continue
			}
			sum := matched[rel]
			matched[rel] = fileCoverage{sum.covered + c.covered, sum.total + c.total}
			if src, err := os.Stat(filepath.Join(rc.Root, filepath.FromSlash(rel))); err == nil && src.ModTime().After(info.ModTime().Add(time.Second)) {
				newer = rel
			}
		}
		if len(matched) == 0 {
			return tools.Output{Status: model.ExecFailed, Reason: fmt.Sprintf("%s: none of its %d files is in the project; was it written for another checkout?", name, len(files))}, nil
		}
		if missing > 0 {
			unchecked = append(unchecked, model.FileIssue{Path: name, Reason: fmt.Sprintf("%d files of the report are not in the project or are ambiguous", missing)})
		}
		if newer != "" {
			unchecked = append(unchecked, model.FileIssue{Path: name, Reason: "older than " + newer + ": the code changed after the tests ran"})
		}
		covered, total := 0, 0
		rels := slices.Sorted(func(yield func(string) bool) {
			for rel := range matched {
				if !yield(rel) {
					return
				}
			}
		})
		for _, rel := range rels {
			c := matched[rel]
			covered, total = covered+c.covered, total+c.total
			if c.covered == 0 && c.total >= coverageMinLines && !discovery.IsTestFile(rel) {
				findings = append(findings, tools.RawFinding{
					RuleID: "rg-coverage.untested-file", Title: "No test runs " + path.Base(rel), Description: fmt.Sprintf("None of its %d measured lines or statements ran during the tests (%s).", c.total, name),
					Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: rel, ControlID: "RG-10.C9",
					Fingerprint: "rg-coverage:untested-file:" + rel, Recommendation: "Add tests for this file, or leave it out of the measure if no test can reach it.",
				})
			}
		}
		unit := "lines"
		if bytes.HasPrefix(bytes.TrimSpace(data), []byte("mode:")) {
			unit = "statements"
		}
		if total > 0 {
			summaries = append(summaries, fmt.Sprintf("%s: %.1f%% of %d %s run by the tests, in %d files", name, 100*float64(covered)/float64(total), total, unit, len(matched)))
		}
	}
	if extra := len(findings) - coverageMaxFindings; extra > 0 {
		findings = findings[:coverageMaxFindings]
		unchecked = append(unchecked, model.FileIssue{Path: "coverage", Reason: fmt.Sprintf("%d more files without any test are not listed", extra)})
	}
	out := finish("rg-coverage", findings, nil)
	out.Unanalyzed, out.Reason = unchecked, strings.Join(summaries, "; ")
	return out, nil
}

func parseCoverage(data []byte) (map[string]fileCoverage, error) {
	trimmed := bytes.TrimSpace(data)
	switch {
	case bytes.HasPrefix(trimmed, []byte("mode:")):
		return parseGoProfile(trimmed)
	case bytes.HasPrefix(trimmed, []byte("<")):
		return parseXMLCoverage(trimmed)
	case bytes.HasPrefix(trimmed, []byte("TN:")) || bytes.HasPrefix(trimmed, []byte("SF:")):
		return parseLCOV(trimmed)
	}
	return nil, errors.New("not a Cobertura, JaCoCo, LCOV or Go coverage report")
}

func parseLCOV(data []byte) (map[string]fileCoverage, error) {
	files := map[string]fileCoverage{}
	hits := map[string]map[int]bool{}
	current := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "SF:"):
			current = strings.TrimPrefix(line, "SF:")
			if hits[current] == nil {
				hits[current] = map[int]bool{}
			}
		case strings.HasPrefix(line, "DA:") && current != "":
			number, count, _ := strings.Cut(strings.TrimPrefix(line, "DA:"), ",")
			n, err1 := strconv.Atoi(number)
			c, err2 := strconv.ParseFloat(strings.Split(count, ",")[0], 64)
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("bad LCOV line %q", line)
			}
			hits[current][n] = hits[current][n] || c > 0
		case line == "end_of_record":
			current = ""
		}
	}
	for file, lines := range hits {
		files[file] = countHits(lines)
	}
	return files, sc.Err()
}

func countHits(lines map[int]bool) (c fileCoverage) {
	for _, hit := range lines {
		c.total++
		if hit {
			c.covered++
		}
	}
	return c
}

func parseGoProfile(data []byte) (map[string]fileCoverage, error) {
	type block struct{ statements, count int }
	blocks := map[string]map[string]block{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if i == 0 || line == "" {
			continue
		}
		fields := strings.Fields(line)
		position, _, ok := strings.Cut(fields[0], ":")
		if len(fields) != 3 || !ok {
			return nil, fmt.Errorf("bad Go cover line %q", line)
		}
		statements, err1 := strconv.Atoi(fields[1])
		count, err2 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("bad Go cover line %q", line)
		}
		if blocks[position] == nil {
			blocks[position] = map[string]block{}
		}
		// The same block appears once per test binary that saw it.
		b := blocks[position][fields[0]]
		blocks[position][fields[0]] = block{statements, b.count + count}
	}
	files := map[string]fileCoverage{}
	for file, list := range blocks {
		var c fileCoverage
		for _, b := range list {
			c.total += b.statements
			if b.count > 0 {
				c.covered += b.statements
			}
		}
		files[file] = c
	}
	return files, nil
}

type xmlCoverage struct {
	XMLName xml.Name
	Sources []string `xml:"sources>source"`
	Classes []struct {
		File  string `xml:"filename,attr"`
		Lines []struct {
			Number int     `xml:"number,attr"`
			Hits   float64 `xml:"hits,attr"`
		} `xml:"lines>line"`
	} `xml:"packages>package>classes>class"`
	Packages []struct {
		Name  string `xml:"name,attr"`
		Files []struct {
			Name     string `xml:"name,attr"`
			Counters []struct {
				Type    string `xml:"type,attr"`
				Missed  int    `xml:"missed,attr"`
				Covered int    `xml:"covered,attr"`
			} `xml:"counter"`
		} `xml:"sourcefile"`
	} `xml:"package"`
}

func parseXMLCoverage(data []byte) (map[string]fileCoverage, error) {
	var doc xmlCoverage
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = false
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("unreadable XML: %w", err)
	}
	files := map[string]fileCoverage{}
	switch doc.XMLName.Local {
	case "coverage":
		hits := map[string]map[int]bool{}
		for _, class := range doc.Classes {
			file := class.File
			for _, source := range doc.Sources {
				if !filepath.IsAbs(file) && filepath.IsAbs(source) {
					file = path.Join(filepath.ToSlash(source), class.File)
					break
				}
			}
			if hits[file] == nil {
				hits[file] = map[int]bool{}
			}
			for _, l := range class.Lines {
				hits[file][l.Number] = hits[file][l.Number] || l.Hits > 0
			}
		}
		for file, lines := range hits {
			files[file] = countHits(lines)
		}
	case "report":
		for _, pkg := range doc.Packages {
			for _, f := range pkg.Files {
				for _, c := range f.Counters {
					if c.Type == "LINE" {
						files[path.Join(pkg.Name, f.Name)] = fileCoverage{c.Covered, c.Covered + c.Missed}
					}
				}
			}
		}
	default:
		return nil, fmt.Errorf("unknown XML report <%s>", doc.XMLName.Local)
	}
	return files, nil
}

type fileIndex []string

func projectFiles(root string) (fileIndex, error) {
	ignored := discovery.IgnoredDirNames()
	var files fileIndex
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() && p != root && slices.Contains(ignored, e.Name()) {
			return filepath.SkipDir
		}
		if e.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	return files, err
}

// find maps a path written by a coverage tool to one file of the project. Tools write absolute paths, paths
// relative to their own directory or a source folder, or Go import paths; a path that fits two files is left out.
func (index fileIndex) find(root, reportDir, written string) string {
	written = filepath.ToSlash(written)
	if filepath.IsAbs(filepath.FromSlash(written)) {
		if rel, err := filepath.Rel(root, filepath.FromSlash(written)); err == nil && !strings.HasPrefix(rel, "..") {
			written = filepath.ToSlash(rel)
		}
	} else if rel, err := filepath.Rel(root, filepath.Join(reportDir, filepath.FromSlash(written))); err == nil && slices.Contains(index, filepath.ToSlash(rel)) {
		return filepath.ToSlash(rel)
	}
	written = strings.TrimPrefix(written, "./")
	if slices.Contains(index, written) {
		return written
	}
	best, tie := "", false
	for _, rel := range index {
		if !strings.HasSuffix("/"+written, "/"+rel) && !strings.HasSuffix(rel, "/"+written) {
			continue
		}
		switch shared := min(len(rel), len(written)); {
		case shared > min(len(best), len(written)):
			best, tie = rel, false
		case shared == min(len(best), len(written)):
			tie = true
		}
	}
	if tie {
		return ""
	}
	return best
}
