package remediation

import (
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

func TestFileTheToolCannotReadIsNotVerified(t *testing.T) {
	loc := model.Location{Path: "app.py", StartLine: 3}
	base := &model.AuditRun{Findings: []model.Finding{{
		ID: "RGF-1", Fingerprint: "f", Severity: model.SeverityHigh, Status: model.StatusOpen, Tool: "bandit", Location: loc,
		Occurrences: []model.Occurrence{{Tool: "bandit", Fingerprint: "f", Location: loc}},
	}}}
	current := &model.AuditRun{Executions: []model.ToolExecution{{Tool: "bandit", Status: model.ExecOK}}}
	if v := Verify(base, current); v.Verified != 1 {
		t.Fatalf("finding gone from a readable file: %+v", v)
	}
	current.Executions[0].Unanalyzed = []model.FileIssue{{Path: "app.py", Reason: "syntax error"}}
	if v := Verify(base, current); v.Verified != 0 || v.Unverified != 1 {
		t.Fatalf("a broken file counts as fixed: %+v", v)
	}
}
