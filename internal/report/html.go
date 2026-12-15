package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

//go:embed assets/report.html.tmpl
var htmlTemplate string

type htmlView struct {
	Run         *model.AuditRun
	Counts      map[string]int
	Severities  []string
	NotExecuted []struct {
		Audit   model.AuditResult
		Control model.ControlResult
	}
	Evidence map[string]model.Evidence
}

var funcs = template.FuncMap{
	"score":    score,
	"decision": decisionLabel,
	"location": location,
	"tools":    toolsOf,
	"lower":    func(v any) string { return strings.ToLower(toString(v)) },
	"pct":      func(f float64) int { return int(f*100 + 0.5) },
	"width": func(v *float64) int {
		if v == nil {
			return 0
		}
		return int(*v + 0.5)
	},
	"executed": func(a model.AuditResult) [2]int {
		r, ap := executedOf(a)
		return [2]int{r, ap}
	},
	"open":    func(f model.Finding) bool { return f.Status.IsOpen() },
	"isNew":   func(f model.Finding) bool { return f.New != nil && *f.New },
	"last":    func(l []string) string { return l[len(l)-1] },
	"short":   func(s string) string { return truncate(s, 16) },
	"seconds": func(ms int64) string { return fmt.Sprintf("%.1fs", float64(ms)/1000) },
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case model.Severity:
		return string(t)
	case model.State:
		return string(t)
	case model.Decision:
		return string(t)
	case model.ExecStatus:
		return string(t)
	}
	return ""
}

var tmpl = template.Must(template.New("report").Funcs(funcs).Parse(htmlTemplate))

func HTML(w io.Writer, run *model.AuditRun) error {
	ev := map[string]model.Evidence{}
	for _, e := range run.Evidence {
		ev[e.ID] = e
	}
	return tmpl.Execute(w, htmlView{Run: run, Counts: stringCounts(run), Severities: []string{"critical", "high", "medium", "low", "info"}, NotExecuted: notExecuted(run), Evidence: ev})
}

func stringCounts(run *model.AuditRun) map[string]int {
	out := map[string]int{}
	for k, v := range counts(run) {
		out[string(k)] = v
	}
	for _, s := range model.Severities {
		out[string(s)] += 0
	}
	return out
}
