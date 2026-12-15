package engine

import (
	"fmt"
	"math"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/catalog"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

var severityPenalty = map[model.Severity]float64{
	model.SeverityCritical: 40, model.SeverityHigh: 20, model.SeverityMedium: 7, model.SeverityLow: 2, model.SeverityInfo: 0,
}

const (
	minorPenaltyCap = 20
	scoreDecay      = 80
)

func auditResults(p *Plan, results []toolResult, findings []model.Finding, attest map[string]attestation) []model.AuditResult {
	toolStatus := map[string]model.ToolExecution{}
	for _, r := range results {
		toolStatus[r.tool.ID] = r.exec
	}
	byControl := map[string][]model.Finding{}
	for _, f := range findings {
		if !f.Status.IsOpen() {
			continue
		}
		byControl[f.ControlID] = append(byControl[f.ControlID], f)
		for _, rc := range f.RelatedControls {
			byControl[rc] = append(byControl[rc], f)
		}
	}
	var out []model.AuditResult
	for _, pa := range p.Audits {
		ar := model.AuditResult{ID: pa.Audit.ID, Slug: pa.Audit.Slug, Name: pa.Audit.Name, Domain: pa.Audit.Domain, Mandatory: pa.Mandatory && pa.Selected, Selected: pa.Selected, Counts: map[model.Severity]int{}}
		for _, pc := range pa.Controls {
			cr := model.ControlResult{ID: pc.Control.ID, Title: pc.Control.Title, Method: pc.Control.Method, Required: pc.Control.Required, State: pc.State, Reason: pc.Reason, Tools: pc.Tools}
			if cr.State == "" {
				cr.State, cr.Reason = toolControlState(pc, toolStatus)
			}
			if a, ok := attest[pc.Control.ID]; ok && cr.State != model.StateNotApplicable && cr.State != model.StateSkipped {
				cr.State, cr.Attested, cr.Reason = a.state, a.reviewer, a.summary
			}
			fs := byControl[pc.Control.ID]
			cr.Findings = len(fs)
			if cr.State != model.StateNotApplicable && cr.State != model.StateSkipped {
				cr.State = withFindings(cr.State, fs)
			}
			ar.Controls = append(ar.Controls, cr)
		}
		for _, f := range findings {
			if f.AuditID == pa.Audit.ID && f.Status.IsOpen() {
				ar.Counts[f.Severity]++
			}
		}
		ar.State, ar.Reason = auditState(pa, ar.Controls)
		if executed(ar.Controls) > 0 {
			s := auditScore(pa.Audit.ID, findings)
			ar.Score = &s
		}
		out = append(out, ar)
	}
	return out
}

func toolControlState(pc PlannedControl, status map[string]model.ToolExecution) (model.State, string) {
	ok, failed := 0, []string{}
	var partial []string
	for _, t := range pc.Tools {
		e := status[t]
		switch e.Status {
		case model.ExecOK:
			ok++
			if n := len(e.Unanalyzed); n > 0 {
				partial = append(partial, fmt.Sprintf("%s could not fully analyze %d file(s), first: %s", t, n, e.Unanalyzed[0].Path))
			}
		case model.ExecSkipped:
			return model.StateSkipped, e.Reason
		case model.ExecMissing, model.ExecNoInput:
			return model.StateNotExecuted, t + ": " + e.Reason
		default:
			failed = append(failed, fmt.Sprintf("%s %s: %s", t, e.Status, e.Reason))
		}
	}
	if ok > 0 && len(partial)+len(failed) > 0 {
		return model.StateWarning, strings.Join(append(partial, failed...), "; ")
	}
	if ok > 0 {
		return model.StatePass, ""
	}
	if len(failed) > 0 {
		return model.StateError, failed[0]
	}
	return model.StateNotExecuted, "no tool ran"
}

func withFindings(state model.State, fs []model.Finding) model.State {
	worst := model.StatePass
	for _, f := range fs {
		switch {
		case f.Kind != model.KindHeuristic && f.Severity.Rank() >= model.SeverityMedium.Rank():
			return model.StateFail
		default:
			if f.Severity.Rank() > model.SeverityInfo.Rank() || f.Kind == model.KindHeuristic {
				worst = model.StateWarning
			}
		}
	}
	if worst == model.StateWarning && (state == model.StatePass || state.Executed()) {
		return model.StateWarning
	}
	return state
}

func executed(cs []model.ControlResult) int {
	n := 0
	for _, c := range cs {
		if c.State.Executed() {
			n++
		}
	}
	return n
}

func auditState(pa PlannedAudit, cs []model.ControlResult) (model.State, string) {
	if !pa.Selected {
		return model.StateSkipped, pa.Reason
	}
	if !pa.Applicable {
		return model.StateNotApplicable, pa.Reason
	}
	count := map[model.State]int{}
	applicable := 0
	for _, c := range cs {
		count[c.State]++
		if c.State != model.StateNotApplicable {
			applicable++
		}
	}
	ran := count[model.StatePass] + count[model.StateFail] + count[model.StateWarning]
	switch {
	case count[model.StateFail] > 0:
		return model.StateFail, ""
	case count[model.StateError] > 0 && ran > 0:
		return model.StateInconclusive, fmt.Sprintf("%d control(s) failed to run; %s", count[model.StateError], orAll(partial(ran, applicable)))
	case count[model.StateWarning] > 0:
		return model.StateWarning, partial(ran, applicable)
	case ran > 0:
		return model.StatePass, partial(ran, applicable)
	case count[model.StateError] > 0:
		return model.StateError, "every executable control failed to run"
	case count[model.StateInconclusive] > 0:
		return model.StateInconclusive, ""
	case applicable == 0:
		return model.StateNotApplicable, "no control applies to this project"
	case count[model.StateSkipped] == applicable:
		return model.StateSkipped, "every applicable control was skipped"
	}
	return model.StateNotExecuted, "no applicable control was executed"
}

func orAll(s string) string {
	if s == "" {
		return "the other controls executed"
	}
	return s
}

func partial(ran, applicable int) string {
	if ran < applicable {
		return fmt.Sprintf("%d of %d applicable controls executed", ran, applicable)
	}
	return ""
}

func auditScore(auditID string, findings []model.Finding) float64 {
	major, minor := 0.0, 0.0
	for _, f := range findings {
		if f.AuditID != auditID || !f.Status.IsOpen() {
			continue
		}
		pen := severityPenalty[f.Severity]
		if f.Kind == model.KindHeuristic {
			pen *= 0.5
		}
		if f.Confidence == model.ConfidenceLow {
			pen *= 0.5
		}
		if f.Severity.Rank() >= model.SeverityMedium.Rank() {
			major += pen
		} else {
			minor += pen
		}
	}
	total := major + math.Min(minor, minorPenaltyCap)
	return math.Round(100*math.Exp(-total/scoreDecay)*10) / 10
}

func computeScore(audits []model.AuditResult, execs []model.ToolExecution, findings []model.Finding) model.Score {
	cat := catalog.MustLoad()
	s := model.Score{}
	applicable, ran := 0, 0
	for _, a := range audits {
		if !a.Selected {
			continue
		}
		for _, c := range a.Controls {
			if c.State == model.StateNotApplicable {
				continue
			}
			applicable++
			if c.State.Executed() {
				ran++
			}
		}
	}
	if applicable > 0 {
		s.Coverage = math.Round(float64(ran)/float64(applicable)*1000) / 1000
	}
	weighted, weights := 0.0, 0.0
	for _, d := range cat.Domains {
		ds := model.DomainScore{ID: d.ID, Name: d.Name, Weight: d.Weight}
		sum, n := 0.0, 0
		for _, a := range audits {
			if a.Domain != d.ID {
				continue
			}
			ds.Audits = append(ds.Audits, a.ID)
			if a.Score != nil {
				sum += *a.Score
				n++
			}
		}
		ds.Executed = n
		if n > 0 {
			v := math.Round(sum/float64(n)*10) / 10
			ds.Score = &v
			weighted += v * d.Weight
			weights += d.Weight
			switch d.ID {
			case "security":
				s.Security = &v
			case "architecture-quality":
				s.Quality = &v
			}
		}
		s.Domains = append(s.Domains, ds)
	}
	if weights > 0 {
		v := math.Round(weighted/weights*10) / 10
		s.Overall = &v
	}
	errors := 0
	for _, e := range execs {
		if e.Status == model.ExecFailed || e.Status == model.ExecTimeout || len(e.Unanalyzed) > 0 {
			errors++
		}
	}
	switch {
	case s.Coverage >= 0.75 && errors == 0:
		s.Confidence = model.ConfidenceHigh
	case s.Coverage >= 0.45:
		s.Confidence = model.ConfidenceMedium
	default:
		s.Confidence = model.ConfidenceLow
	}
	s.ResidualRisk = residualRisk(findings, s.Coverage)
	return s
}

func residualRisk(findings []model.Finding, coverage float64) string {
	counts := map[model.Severity]int{}
	for _, f := range findings {
		if f.Status.IsOpen() && f.Kind != model.KindHeuristic {
			counts[f.Severity]++
		}
	}
	switch {
	case counts[model.SeverityCritical] > 0:
		return fmt.Sprintf("critical: %d open critical finding(s)", counts[model.SeverityCritical])
	case counts[model.SeverityHigh] > 0:
		return fmt.Sprintf("high: %d open high finding(s)", counts[model.SeverityHigh])
	case coverage < 0.5:
		return fmt.Sprintf("unknown: only %.0f%% of applicable controls executed", coverage*100)
	case counts[model.SeverityMedium] > 0:
		return fmt.Sprintf("medium: %d open medium finding(s)", counts[model.SeverityMedium])
	}
	return "low: no open finding above low severity in the audited scope"
}
