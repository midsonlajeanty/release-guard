package remediation

import (
	"testing"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

func TestFileTheToolCannotReadIsNotVerified(t *testing.T) {
	loc := model.Location{Path: "app.py", StartLine: 3}
	base := &model.AuditRun{Findings: []model.Finding{{
		ID: "RGF-1", Fingerprint: "f", Severity: model.SeverityHigh, Status: model.StatusOpen, Tool: "bandit", Location: loc,
		Occurrences: []model.Occurrence{{Tool: "bandit", Fingerprint: "f", Location: loc}},
	}}}
	current := &model.AuditRun{Executions: []model.ToolExecution{{Tool: "bandit", Status: model.ExecOK}}}
	if v := Verify(base, current, nil); v.Verified != 1 {
		t.Fatalf("finding gone from a readable file: %+v", v)
	}
	current.Executions[0].Unanalyzed = []model.FileIssue{{Path: "app.py", Reason: "syntax error"}}
	if v := Verify(base, current, nil); v.Verified != 0 || v.Unverified != 1 {
		t.Fatalf("a broken file counts as fixed: %+v", v)
	}
}

func TestVerifyOutcomes(t *testing.T) {
	loc := model.Location{Path: "app.py", StartLine: 3}
	tool := func(id, fp string) model.Finding {
		return model.Finding{ID: id, Fingerprint: fp, Severity: model.SeverityHigh, Status: model.StatusOpen, Tool: "bandit", Location: loc,
			Occurrences: []model.Occurrence{{Tool: "bandit", Fingerprint: fp, Location: loc}}}
	}
	review := model.Finding{ID: "RGF-r", Fingerprint: "r", Severity: model.SeverityMedium, Status: model.StatusOpen, Source: model.SourceAgent, ControlID: "RG-05.C5", Location: loc}
	base := &model.AuditRun{Findings: []model.Finding{tool("RGF-fixed", "a"), tool("RGF-open", "b"), tool("RGF-accepted", "c"), review}}
	accepted := tool("RGF-accepted", "c")
	accepted.Status = model.StatusAcceptedRisk
	current := &model.AuditRun{Executions: []model.ToolExecution{{Tool: "bandit", Status: model.ExecOK}}, Findings: []model.Finding{tool("RGF-open", "b"), accepted}}
	got := func(v Verification) map[string]string {
		m := map[string]string{}
		for _, o := range v.Outcomes {
			m[o.ID] = o.Status
		}
		return m
	}
	v := Verify(base, current, nil)
	want := map[string]string{"RGF-fixed": "verified", "RGF-open": "still_open", "RGF-accepted": "accepted", "RGF-r": "unverified"}
	if g := got(v); len(g) != len(want) || g["RGF-fixed"] != want["RGF-fixed"] || g["RGF-open"] != want["RGF-open"] || g["RGF-accepted"] != want["RGF-accepted"] || g["RGF-r"] != want["RGF-r"] {
		t.Fatalf("outcomes %v", g)
	}
	if v.Verified != 1 || v.Accepted != 1 || v.StillOpen != 1 || v.Unverified != 1 {
		t.Fatalf("counts %+v", v)
	}
	current.Audits = []model.AuditResult{{Controls: []model.ControlResult{{ID: "RG-05.C5", State: model.StatePass, Attested: "agent:application-security-auditor"}}}}
	if g := got(Verify(base, current, nil)); g["RGF-r"] != "verified" {
		t.Fatalf("a review finding absent after a new PASS review: %s", g["RGF-r"])
	}
	current.Executions[0].Status = model.ExecMissing
	if g := got(Verify(base, current, nil)); g["RGF-fixed"] != "unverified" {
		t.Fatalf("a missing tool verified a fix: %s", g["RGF-fixed"])
	}
}

func TestNarrowedScopeIsNotAFix(t *testing.T) {
	loc := model.Location{Path: "legacy/app.py", StartLine: 3}
	f := model.Finding{ID: "RGF-1", Fingerprint: "f", Severity: model.SeverityHigh, Status: model.StatusOpen, Tool: "bandit", ControlID: "RG-05.C2", Location: loc,
		Occurrences: []model.Occurrence{{Tool: "bandit", Fingerprint: "f", Location: loc}}}
	base := &model.AuditRun{Findings: []model.Finding{f}}
	current := &model.AuditRun{Executions: []model.ToolExecution{{Tool: "bandit", Status: model.ExecOK}},
		Audits: []model.AuditResult{{Controls: []model.ControlResult{{ID: "RG-05.C2", State: model.StatePass}}}}}
	if v := Verify(base, current, nil); v.Verified != 1 {
		t.Fatalf("baseline: %+v", v)
	}
	if v := Verify(base, current, []string{"legacy/"}); v.Verified != 0 || v.Unverified != 1 {
		t.Fatalf("an excluded file counted as fixed: %+v", v)
	}
	current.Audits[0].Controls[0].State = model.StateNotExecuted
	if v := Verify(base, current, nil); v.Verified != 0 || v.Unverified != 1 {
		t.Fatalf("a control that did not run counted as fixed: %+v", v)
	}
}
