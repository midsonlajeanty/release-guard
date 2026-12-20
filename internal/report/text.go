package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) decision(d model.Decision) string {
	code := map[model.Decision]string{model.DecisionReady: "1;32", model.DecisionReadyConditions: "1;33", model.DecisionBlocked: "1;31", model.DecisionInconclusive: "1;35"}[d]
	return p.wrap(code, decisionLabel(d))
}

func (p palette) severity(s model.Severity) string {
	code := map[model.Severity]string{model.SeverityCritical: "1;31", model.SeverityHigh: "31", model.SeverityMedium: "33", model.SeverityLow: "36", model.SeverityInfo: "2"}[s]
	return p.wrap(code, fmt.Sprintf("%-8s", s))
}

func Terminal(w io.Writer, run *model.AuditRun, color bool) error {
	p := palette{on: color}
	c := counts(run)
	fmt.Fprintf(w, "\n%s  %s\n", p.wrap("1", "Release Guard"), run.Project.Name)
	fmt.Fprintf(w, "revision %s  profile %s  run %s\n\n", run.Revision.String(), run.Profile, run.RunID)
	fmt.Fprintf(w, "Decision   %s\n", p.decision(run.Gate.Decision))
	fmt.Fprintf(w, "Score      %s/100  (security %s, quality %s)\n", score(run.Score.Overall), score(run.Score.Security), score(run.Score.Quality))
	fmt.Fprintf(w, "Coverage   %.0f%% of applicable controls executed, confidence %s\n", run.Score.Coverage*100, run.Score.Confidence)
	fmt.Fprintf(w, "Risk       %s\n", run.Score.ResidualRisk)
	fmt.Fprintf(w, "Findings   %d critical, %d high, %d medium, %d low, %d info (open)\n\n",
		c[model.SeverityCritical], c[model.SeverityHigh], c[model.SeverityMedium], c[model.SeverityLow], c[model.SeverityInfo])

	fmt.Fprintln(w, p.wrap("1", "Audits"))
	for _, a := range run.Audits {
		if !a.Selected {
			continue
		}
		ran, applicable := executedOf(a)
		fmt.Fprintf(w, "  %-6s %-34s %-15s score %-4s controls %d/%d\n", a.ID, truncate(a.Name, 34), a.State, score(a.Score), ran, applicable)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, p.wrap("1", "Tools"))
	for _, e := range run.Executions {
		reason := ""
		if e.Status != model.ExecOK && e.Reason != "" {
			reason = "  " + truncate(e.Reason, 70)
		}
		fmt.Fprintf(w, "  %-18s %-10s %-9s %4d findings %8s%s\n", e.Tool, e.Version, e.Status, e.Findings, (time.Duration(e.DurationMS) * time.Millisecond).Round(10*time.Millisecond), reason)
	}
	if files := run.UnanalyzedFiles(); len(files) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.wrap("1", "Files not fully analyzed"))
		for i, f := range files {
			if i == 10 {
				fmt.Fprintf(w, "  ... %d more in the report\n", len(files)-i)
				break
			}
			fmt.Fprintf(w, "  %s  %s [%s]\n", position(f), truncate(f.Reason, 70), strings.Join(f.Tools, ", "))
		}
	}
	open := 0
	for _, f := range run.Findings {
		if f.Status.IsOpen() {
			open++
		}
	}
	if open > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.wrap("1", "Top findings"))
		shown := 0
		for _, f := range run.Findings {
			if !f.Status.IsOpen() || f.Severity == model.SeverityInfo {
				continue
			}
			marker := ""
			if f.Kind == model.KindHeuristic {
				marker = " [heuristic]"
			}
			fmt.Fprintf(w, "  %s %s  %s%s\n           %s  (%s)\n", p.severity(f.Severity), f.ID, truncate(f.Title, 90), marker, location(f), toolsOf(f))
			shown++
			if shown == 15 {
				break
			}
		}
		if open > shown {
			fmt.Fprintf(w, "  ... %d more: release-guard findings\n", open-shown)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, p.wrap("1", "Gate"))
	for _, r := range run.Gate.Reasons {
		fmt.Fprintf(w, "  %-22s %s\n", decisionLabel(r.Outcome), r.Message)
	}
	fmt.Fprintf(w, "\n%s\n", p.wrap("2", run.Gate.Limits[len(run.Gate.Limits)-1]))
	return nil
}

func position(f model.FileIssue) string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.Path, f.Line)
	}
	return f.Path
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", "<br>")
}

// code renders repository text, such as file names, as an inline code span that cannot break a table or the span.
func code(s string) string { return "`" + cell(strings.ReplaceAll(s, "`", "'")) + "`" }

func short(hash string) string { return hash[:min(16, len(hash))] }

func Markdown(w io.Writer, run *model.AuditRun) error {
	var b strings.Builder
	c := counts(run)
	pf := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	pf("# Release Guard report: %s\n\n", cell(run.Project.Name))
	pf("> **Decision: %s** under the `%s` policy. Score %s/100, %.0f%% control coverage, %s confidence.\n\n", decisionLabel(run.Gate.Decision), run.Profile, score(run.Score.Overall), run.Score.Coverage*100, run.Score.Confidence)

	pf("## Executive summary\n\n")
	pf("| Indicator | Value |\n|---|---|\n")
	pf("| Release decision | **%s** |\n", decisionLabel(run.Gate.Decision))
	pf("| Overall score | %s / 100 |\n| Security score | %s |\n| Quality score | %s |\n", score(run.Score.Overall), score(run.Score.Security), score(run.Score.Quality))
	pf("| Control coverage | %.0f%% |\n| Confidence | %s |\n| Residual risk | %s |\n", run.Score.Coverage*100, run.Score.Confidence, cell(run.Score.ResidualRisk))
	pf("| Open findings | %d critical, %d high, %d medium, %d low, %d info |\n\n", c[model.SeverityCritical], c[model.SeverityHigh], c[model.SeverityMedium], c[model.SeverityLow], c[model.SeverityInfo])

	pf("## Project\n\n| Field | Value |\n|---|---|\n")
	pf("| Name | %s |\n| Root | `%s` |\n| Revision | `%s` |\n", cell(run.Project.Name), run.Root, run.Revision.String())
	if run.Revision.Branch != "" {
		pf("| Branch | %s |\n", cell(run.Revision.Branch))
	}
	pf("| Run | `%s` |\n| Started | %s |\n| Finished | %s |\n| Release Guard | %s |\n| Configuration hash | `%s` |\n\n",
		run.RunID, run.StartedAt.Format(time.RFC3339), run.FinishedAt.Format(time.RFC3339), run.GuardVersion, run.ConfigHash)

	pf("## Technology profile\n\n")
	var langs []string
	for _, l := range run.Project.Languages {
		langs = append(langs, fmt.Sprintf("%s (%d)", l.Name, l.Files))
	}
	pf("- Languages: %s\n", orNone(strings.Join(langs, ", ")))
	pf("- Infrastructure: %s\n- CI: %s\n- APIs: %s\n- Data stores: %s\n", orNone(strings.Join(run.Project.Infrastructure, ", ")), orNone(strings.Join(run.Project.CI, ", ")), orNone(strings.Join(run.Project.APIs, ", ")), orNone(strings.Join(run.Project.Databases, ", ")))
	pf("- Source files: %d, test files: %d, test frameworks: %s\n", run.Project.SourceFiles, run.Project.TestFiles, orNone(strings.Join(run.Project.TestFrameworks, ", ")))
	if len(run.Project.Sensitive) > 0 {
		pf("- Sensitive features: %s\n", strings.Join(run.Project.Sensitive, ", "))
	}
	if len(run.Project.Components) > 0 {
		pf("\n| Component | Ecosystem | Frameworks | Lockfile | Dependencies |\n|---|---|---|---|---|\n")
		for _, comp := range run.Project.Components {
			lock := "missing"
			if len(comp.Lockfiles) > 0 {
				lock = strings.Join(comp.Lockfiles, ", ")
			}
			pf("| %s | %s | %s | %s | %d |\n", code(comp.Manifest), comp.Ecosystem, cell(orNone(strings.Join(comp.Frameworks, ", "))), cell(lock), comp.Dependencies)
		}
	}
	pf("\n## Scope and permissions\n\n")
	pf("- Network: `%s` (metadata allows rule and vulnerability database downloads and package coordinates lookups; source code is never sent)\n", run.Permissions.Network)
	pf("- Project code execution: %v", run.Permissions.ExecProject)
	if run.Permissions.MutationTests {
		pf(", with mutation tests")
	}
	pf("\n- Active testing: %v", run.Permissions.ActiveTesting)
	if run.Permissions.Browser {
		pf(", with a browser")
	}
	if run.Permissions.FuzzAPI {
		pf(", with API fuzzing")
	}
	if run.Permissions.Crawl {
		pf(", with a crawl")
	}
	if run.Permissions.LoadTest {
		pf(", with a load test")
	}
	if len(run.Permissions.ActiveTargets) > 0 {
		pf(" (targets: %s)", strings.Join(run.Permissions.ActiveTargets, ", "))
	}
	pf("\n")
	if len(run.Selection) > 0 {
		pf("- Audits selected: %s\n", strings.Join(run.Selection, ", "))
	}

	pf("\n## Release decision\n\n**%s**\n\n| Rule | Outcome | Detail |\n|---|---|---|\n", decisionLabel(run.Gate.Decision))
	for _, r := range run.Gate.Reasons {
		pf("| %s | %s | %s |\n", r.Rule, decisionLabel(r.Outcome), cell(r.Message))
	}
	pf("\nThis decision is limited as follows:\n\n")
	for _, l := range run.Gate.Limits {
		pf("- %s\n", l)
	}

	pf("\n## Scores\n\n| Domain | Weight | Score | Audits with results |\n|---|---:|---:|---:|\n")
	for _, d := range run.Score.Domains {
		pf("| %s | %.0f%% | %s | %d of %d |\n", d.Name, d.Weight, score(d.Score), d.Executed, len(d.Audits))
	}
	pf("\nA domain without results has no score: it is never counted as passing.\n")

	pf("\n## Audits\n\n| Audit | State | Score | Controls executed | Open findings | Note |\n|---|---|---:|---:|---:|---|\n")
	for _, a := range run.Audits {
		ran, applicable := executedOf(a)
		n := 0
		for _, v := range a.Counts {
			n += v
		}
		pf("| %s %s | %s | %s | %d/%d | %d | %s |\n", a.ID, a.Name, a.State, score(a.Score), ran, applicable, n, cell(a.Reason))
	}

	ne := notExecuted(run)
	pf("\n## Controls not executed\n\n")
	if len(ne) == 0 {
		pf("Every applicable control of the selected audits was executed.\n")
	} else {
		pf("| Control | Method | State | Reason |\n|---|---|---|---|\n")
		for _, x := range ne {
			req := ""
			if x.Audit.Mandatory && (x.Control.Required || x.Control.Method == "agent") {
				req = " (mandatory audit)"
			}
			pf("| %s %s%s | %s | %s | %s |\n", x.Control.ID, cell(x.Control.Title), req, x.Control.Method, x.Control.State, cell(x.Control.Reason))
		}
	}

	pf("\n## Tools\n\n| Tool | Version | Status | Duration | Findings | Evidence |\n|---|---|---|---:|---:|---|\n")
	evidence := map[string]model.Evidence{}
	for _, e := range run.Evidence {
		evidence[e.ID] = e
	}
	for _, e := range run.Executions {
		ev := ""
		if x, ok := evidence[e.EvidenceID]; ok {
			ev = fmt.Sprintf("%s sha256 `%s`", code(x.Path), short(x.SHA256))
		}
		status := string(e.Status)
		if e.Status != model.ExecOK && e.Reason != "" {
			status += ": " + e.Reason
		}
		pf("| %s | %s | %s | %.1fs | %d | %s |\n", e.Tool, orNone(e.Version), cell(status), float64(e.DurationMS)/1000, e.Findings, ev)
	}

	if files := run.UnanalyzedFiles(); len(files) > 0 {
		pf("\n## Files not fully analyzed\n\nThe absence of findings in these files proves nothing. Fix or exclude them, then run the audit again.\n\n| File | Reason | Tools |\n|---|---|---|\n")
		for _, f := range files {
			pf("| `%s` | %s | %s |\n", cell(position(f)), cell(f.Reason), strings.Join(f.Tools, ", "))
		}
	}

	pf("\n## Findings\n\n")
	if len(run.Findings) == 0 {
		pf("No finding in the audited scope.\n")
	}
	for _, sev := range model.Severities {
		var list []model.Finding
		for _, f := range run.Findings {
			if f.Severity == sev {
				list = append(list, f)
			}
		}
		if len(list) == 0 {
			continue
		}
		pf("### %s (%d)\n\n", strings.ToUpper(string(sev[:1]))+string(sev[1:]), len(list))
		for _, f := range list {
			flags := []string{string(f.Status), "confidence " + string(f.Confidence)}
			if f.Kind != model.KindDetected {
				flags = append(flags, string(f.Kind))
			}
			if f.New != nil && *f.New {
				flags = append(flags, "new")
			}
			pf("#### %s %s\n\n", f.ID, cell(f.Title))
			pf("- Location: %s\n- Audit: %s, control %s\n- Detected by: %s (%s)\n", code(location(f)), f.AuditID, f.ControlID, toolsOf(f), strings.Join(flags, ", "))
			if f.Description != "" && f.Description != f.Title {
				pf("- Detail: %s\n", cell(f.Description))
			}
			if f.Snippet != "" {
				pf("- Code: %s\n", code(f.Snippet))
			}
			if f.Recommendation != "" {
				pf("- Recommendation: %s\n", cell(f.Recommendation))
			}
			if len(f.References) > 0 {
				var refs []string
				for _, r := range f.References {
					s := r.Standard + " " + r.ID
					if r.Version != "" {
						s += " (" + r.Version + ")"
					}
					refs = append(refs, s)
				}
				pf("- References: %s\n", strings.Join(refs, "; "))
			}
			if f.StatusReason != "" {
				pf("- Status reason: %s\n", cell(f.StatusReason))
			}
			if len(f.Occurrences) > 1 {
				pf("- Merged from %d tool results: ", len(f.Occurrences))
				var occ []string
				for _, o := range f.Occurrences {
					occ = append(occ, fmt.Sprintf("%s `%s`", o.Tool, o.RuleID))
				}
				pf("%s\n", strings.Join(occ, ", "))
			}
			pf("\n")
		}
	}
	if len(run.AcceptedRisks) > 0 {
		pf("## Accepted risks\n\n| Id | Owner | Expires | Justification |\n|---|---|---|---|\n")
		for _, r := range run.AcceptedRisks {
			pf("| %s | %s | %s | %s |\n", r.ID, cell(r.Owner), orNone(r.Expires), cell(r.Justification))
		}
		pf("\n")
	}
	pf("## Next steps\n\n- `release-guard fix-plan` builds a prioritized remediation plan from these findings.\n- `release-guard verify` re-runs the tools and confirms which findings are resolved.\n- Agent or human reviews of controls marked NOT_EXECUTED can be recorded with `release-guard record`.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
