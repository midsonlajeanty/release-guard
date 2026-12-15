package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

var extensions = map[string]string{"md": "md", "markdown": "md", "json": "json", "html": "html", "sarif": "sarif", "junit": "junit.xml", "terminal": "txt"}

func Formats() []string { return []string{"terminal", "md", "json", "html", "sarif", "junit"} }

func Extension(format string) (string, bool) {
	e, ok := extensions[format]
	return e, ok
}

func Write(w io.Writer, run *model.AuditRun, format string, color bool) error {
	switch format {
	case "terminal", "":
		return Terminal(w, run, color)
	case "md", "markdown":
		return Markdown(w, run)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(run)
	case "html":
		return HTML(w, run)
	case "sarif":
		return SARIF(w, run)
	case "junit":
		return JUnit(w, run)
	}
	return fmt.Errorf("unknown format %q (valid: %s)", format, strings.Join(Formats(), ", "))
}

func counts(run *model.AuditRun) map[model.Severity]int {
	c := map[model.Severity]int{}
	for _, f := range run.Findings {
		if f.Status.IsOpen() {
			c[f.Severity]++
		}
	}
	return c
}

func score(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.0f", *v)
}

func location(f model.Finding) string {
	if f.Location.Path == "" {
		return "(project)"
	}
	if f.Location.StartLine > 0 {
		return fmt.Sprintf("%s:%d", f.Location.Path, f.Location.StartLine)
	}
	return f.Location.Path
}

func toolsOf(f model.Finding) string {
	seen := map[string]bool{}
	var out []string
	for _, o := range f.Occurrences {
		if !seen[o.Tool] {
			seen[o.Tool] = true
			out = append(out, o.Tool)
		}
	}
	if len(out) == 0 {
		out = []string{f.Tool}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func notExecuted(run *model.AuditRun) []struct {
	Audit   model.AuditResult
	Control model.ControlResult
} {
	var out []struct {
		Audit   model.AuditResult
		Control model.ControlResult
	}
	for _, a := range run.Audits {
		if !a.Selected {
			continue
		}
		for _, c := range a.Controls {
			if !c.State.Executed() && c.State != model.StateNotApplicable {
				out = append(out, struct {
					Audit   model.AuditResult
					Control model.ControlResult
				}{a, c})
			}
		}
	}
	return out
}

func decisionLabel(d model.Decision) string {
	return strings.ReplaceAll(string(d), "_", " ")
}

func executedOf(a model.AuditResult) (int, int) {
	ran, applicable := 0, 0
	for _, c := range a.Controls {
		if c.State != model.StateNotApplicable {
			applicable++
		}
		if c.State.Executed() {
			ran++
		}
	}
	return ran, applicable
}
