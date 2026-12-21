package engine

import (
	"testing"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

func TestToolControlStateForEachToolStatus(t *testing.T) {
	cases := []struct {
		status model.ExecStatus
		want   model.State
	}{
		{model.ExecOK, model.StatePass},
		{model.ExecSkipped, model.StateSkipped},
		{model.ExecMissing, model.StateNotExecuted},
		{model.ExecNoInput, model.StateNotExecuted},
		{model.ExecFailed, model.StateError},
		{model.ExecTimeout, model.StateError},
		{model.ExecCanceled, model.StateError},
	}
	for _, c := range cases {
		got, _ := toolControlState(PlannedControl{Tools: []string{"t"}}, map[string]model.ToolExecution{"t": {Tool: "t", Status: c.status}})
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.status, got, c.want)
		}
	}
	got, _ := toolControlState(PlannedControl{Tools: []string{"a", "b"}}, map[string]model.ToolExecution{"a": {Status: model.ExecOK}, "b": {Status: model.ExecFailed}})
	if got != model.StateWarning {
		t.Errorf("one tool failed out of two: got %s", got)
	}
}

func TestAuditStateForEachCase(t *testing.T) {
	ctl := func(states ...model.State) []model.ControlResult {
		var cs []model.ControlResult
		for _, s := range states {
			cs = append(cs, model.ControlResult{State: s})
		}
		return cs
	}
	run := PlannedAudit{Selected: true, Applicable: true}
	cases := []struct {
		name string
		pa   PlannedAudit
		cs   []model.ControlResult
		want model.State
	}{
		{"not selected", PlannedAudit{}, nil, model.StateSkipped},
		{"not applicable", PlannedAudit{Selected: true}, nil, model.StateNotApplicable},
		{"failure wins", run, ctl(model.StatePass, model.StateFail, model.StateError), model.StateFail},
		{"warning", run, ctl(model.StatePass, model.StateWarning), model.StateWarning},
		{"pass", run, ctl(model.StatePass, model.StateNotExecuted), model.StatePass},
		{"every tool failed", run, ctl(model.StateError, model.StateError), model.StateError},
		{"only an inconclusive review", run, ctl(model.StateInconclusive, model.StateNotExecuted), model.StateInconclusive},
		{"nothing ran", run, ctl(model.StateNotExecuted, model.StateNotApplicable), model.StateNotExecuted},
	}
	for _, c := range cases {
		if got, _ := auditState(c.pa, c.cs); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestCoverageCountsOnlyApplicableSelectedControls(t *testing.T) {
	audits := []model.AuditResult{
		{Selected: true, Controls: []model.ControlResult{{State: model.StatePass}, {State: model.StateFail}, {State: model.StateNotExecuted}, {State: model.StateNotApplicable}}},
		{Selected: false, Controls: []model.ControlResult{{State: model.StateNotExecuted}}},
	}
	s := computeScore(audits, nil, nil)
	if s.Coverage != 0.667 || s.Confidence != model.ConfidenceMedium {
		t.Fatalf("coverage %v confidence %s", s.Coverage, s.Confidence)
	}
	audits[0].Controls[2].State = model.StateWarning
	if s := computeScore(audits, nil, nil); s.Coverage != 1 || s.Confidence != model.ConfidenceHigh {
		t.Fatalf("full coverage: %v %s", s.Coverage, s.Confidence)
	}
	if s := computeScore(audits, []model.ToolExecution{{Status: model.ExecFailed}}, nil); s.Confidence != model.ConfidenceMedium {
		t.Fatalf("a failed tool must lower confidence: %s", s.Confidence)
	}
	audits[0].Controls = []model.ControlResult{{State: model.StatePass}, {State: model.StateNotExecuted}, {State: model.StateNotExecuted}}
	if s := computeScore(audits, nil, nil); s.Confidence != model.ConfidenceLow {
		t.Fatalf("a third of the controls: %s", s.Confidence)
	}
}
