package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/config"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

func ptr(f float64) *float64 { return &f }

func baseRun() *model.AuditRun {
	return &model.AuditRun{
		Root: "/p", Revision: model.Revision{Commit: "abc"}, FinishedAt: time.Now(),
		Score: model.Score{Overall: ptr(90), Coverage: 0.9},
		Audits: []model.AuditResult{{ID: "RG-05", Slug: "security", Mandatory: true, Selected: true, State: model.StatePass,
			Controls: []model.ControlResult{{ID: "RG-05.C1", Method: "tool", Required: true, State: model.StatePass}}}},
		Executions: []model.ToolExecution{{Tool: "gitleaks", Version: "8", Status: model.ExecOK}},
	}
}

func eval(t *testing.T, run *model.AuditRun, profile string, cfg *config.Config) model.GateResult {
	t.Helper()
	if cfg == nil {
		cfg = config.Default()
	}
	eff, err := Resolve(profile, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return Evaluate(run, eff, time.Now())
}

func TestReadyWhenEverythingPasses(t *testing.T) {
	g := eval(t, baseRun(), "standard", nil)
	if g.Decision != model.DecisionReady {
		t.Fatalf("got %s: %+v", g.Decision, g.Reasons)
	}
	if len(g.Limits) == 0 || !strings.Contains(strings.Join(g.Limits, " "), "not a guarantee") {
		t.Fatal("READY must state its limits")
	}
}

func TestCriticalCannotBeCompensatedByScore(t *testing.T) {
	run := baseRun()
	run.Score.Overall = ptr(99)
	run.Findings = []model.Finding{{ID: "F1", Severity: model.SeverityCritical, Kind: model.KindDetected, Status: model.StatusOpen}}
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionBlocked {
		t.Fatalf("got %s", g.Decision)
	}
}

func TestMissingMandatoryControlIsNeverAPass(t *testing.T) {
	run := baseRun()
	run.Audits[0].Controls[0].State = model.StateNotExecuted
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("standard: got %s", g.Decision)
	}
	if g := eval(t, run, "production", nil); g.Decision != model.DecisionBlocked {
		t.Fatalf("production: got %s", g.Decision)
	}
}

func TestToolErrorOnMandatoryControl(t *testing.T) {
	run := baseRun()
	run.Audits[0].Controls[0].State = model.StateError
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("got %s", g.Decision)
	}
}

func TestHeuristicsAndAcceptedRisksGiveConditions(t *testing.T) {
	run := baseRun()
	run.Findings = []model.Finding{
		{ID: "H", Severity: model.SeverityLow, Kind: model.KindHeuristic, Status: model.StatusNeedsReview},
		{ID: "A", Severity: model.SeverityHigh, Kind: model.KindDetected, Status: model.StatusAcceptedRisk},
	}
	g := eval(t, run, "standard", nil)
	if g.Decision != model.DecisionReadyConditions || len(g.Conditions) != 2 {
		t.Fatalf("got %s %v", g.Decision, g.Conditions)
	}
}

func TestHeuristicHighDoesNotBlockAlone(t *testing.T) {
	run := baseRun()
	run.Findings = []model.Finding{{ID: "H", Severity: model.SeverityCritical, Kind: model.KindHeuristic, Status: model.StatusNeedsReview}}
	if g := eval(t, run, "standard", nil); g.Decision == model.DecisionBlocked {
		t.Fatal("a heuristic signal must not block on its own")
	}
}

func TestRepositoryRelaxationIsVisible(t *testing.T) {
	cfg, err := config.Parse([]byte("version: 1\nthresholds:\n  max_open: {critical: 5}\n  min_score: 10\n"))
	if err != nil {
		t.Fatal(err)
	}
	run := baseRun()
	run.Findings = []model.Finding{{ID: "F1", Severity: model.SeverityCritical, Kind: model.KindDetected, Status: model.StatusOpen}}
	g := eval(t, run, "standard", cfg)
	if g.Decision != model.DecisionReadyConditions {
		t.Fatalf("got %s", g.Decision)
	}
	found := false
	for _, r := range g.Reasons {
		if r.Rule == "policy_relaxation" {
			found = true
		}
	}
	if !found {
		t.Fatal("relaxation must be reported")
	}
}

func TestLowCoverageIsInconclusive(t *testing.T) {
	run := baseRun()
	run.Score.Coverage = 0.1
	if g := eval(t, run, "production", nil); g.Decision != model.DecisionBlocked && g.Decision != model.DecisionInconclusive {
		t.Fatalf("got %s", g.Decision)
	}
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("got %s", g.Decision)
	}
}

func TestPartialRunIsInconclusive(t *testing.T) {
	run := baseRun()
	run.Partial = true
	if g := eval(t, run, "quick", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("got %s", g.Decision)
	}
}

func TestUnknownProfile(t *testing.T) {
	if _, err := Resolve("yolo", config.Default()); err == nil {
		t.Fatal("expected error")
	}
}

func TestProfilesAreIndependentCopies(t *testing.T) {
	a, _ := Get("standard")
	a.BlockOpen[model.SeverityLow] = 0
	b, _ := Get("standard")
	if _, ok := b.BlockOpen[model.SeverityLow]; ok {
		t.Fatal("profiles must not share maps")
	}
}

func TestExplicitSelectionIsNotAReleaseDecision(t *testing.T) {
	run := baseRun()
	run.Selection = []string{"security"}
	run.Audits = append(run.Audits, model.AuditResult{ID: "RG-04", Slug: "dependencies", State: model.StateSkipped})
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("a mandatory audit left out of the selection: got %s", g.Decision)
	}
	if g := eval(t, run, "production", nil); g.Decision != model.DecisionBlocked {
		t.Fatalf("production: got %s", g.Decision)
	}
	run.Audits[len(run.Audits)-1] = model.AuditResult{ID: "RG-12", Slug: "design", State: model.StateSkipped}
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionReadyConditions {
		t.Fatalf("an optional audit left out: got %s", g.Decision)
	}
}

func TestNonMandatoryToolErrorIsVisible(t *testing.T) {
	run := baseRun()
	run.Audits = append(run.Audits, model.AuditResult{ID: "RG-04", Slug: "dependencies", Selected: true, State: model.StateInconclusive,
		Controls: []model.ControlResult{{ID: "RG-04.C1", Method: "tool", State: model.StateError}}})
	g := eval(t, run, "standard", nil)
	if g.Decision == model.DecisionReady {
		t.Fatal("a failed tool must not leave the decision READY")
	}
}

func TestUnanalyzedFilesAreAConditionOfTheDecision(t *testing.T) {
	run := baseRun()
	run.Executions = append(run.Executions,
		model.ToolExecution{Tool: "ruff", Status: model.ExecOK, Unanalyzed: []model.FileIssue{{Path: "a.py", Reason: "syntax error"}}},
		model.ToolExecution{Tool: "bandit", Status: model.ExecOK, Unanalyzed: []model.FileIssue{{Path: "a.py", Reason: "syntax error"}}})
	g := eval(t, run, "standard", nil)
	if g.Decision != model.DecisionReadyConditions {
		t.Fatalf("got %s", g.Decision)
	}
	for _, r := range g.Reasons {
		if strings.Contains(r.Message, "1 file(s)") && strings.Contains(r.Message, "a.py (ruff, bandit)") {
			return
		}
	}
	t.Fatalf("no reason names the file: %+v", g.Reasons)
}

func TestRepositoryCannotHideScopeSilently(t *testing.T) {
	for _, doc := range []string{"exclude: ['**']", "audits: {exclude: [security]}", "audits: {exclude: [RG-05]}", "audits: {include: [design]}"} {
		cfg, err := config.Parse([]byte("version: 1\n" + doc + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if g := eval(t, baseRun(), "standard", cfg); g.Decision != model.DecisionReadyConditions {
			t.Errorf("%s: got %s", doc, g.Decision)
		}
	}
	cfg, err := config.Parse([]byte("version: 1\naudits: {exclude: [design]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if g := eval(t, baseRun(), "standard", cfg); g.Decision != model.DecisionReady {
		t.Errorf("optional audit excluded: got %s", g.Decision)
	}
}

func TestReevaluationCountsAuditsThatNeverRan(t *testing.T) {
	run := baseRun()
	run.Audits = append(run.Audits, model.AuditResult{ID: "RG-02", Slug: "quality", State: model.StateSkipped}, model.AuditResult{ID: "RG-16", Slug: "infrastructure", State: model.StateSkipped})
	for profile, want := range map[string]model.Decision{"quick": model.DecisionReady, "standard": model.DecisionInconclusive, "production": model.DecisionBlocked} {
		eff, err := Resolve(profile, config.Default())
		if err != nil {
			t.Fatal(err)
		}
		Reevaluate(run, eff, time.Now())
		if run.Gate.Decision != want {
			t.Errorf("%s: got %s, want %s", profile, run.Gate.Decision, want)
		}
		for _, r := range run.Gate.Reasons {
			if strings.Contains(r.Message, "infrastructure") {
				t.Errorf("%s: an audit that does not apply is reported missing: %s", profile, r.Message)
			}
		}
	}
}

func TestTruncatedInventoryIsInconclusive(t *testing.T) {
	run := baseRun()
	run.Project.Truncated = true
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("got %s", g.Decision)
	}
}

func TestMandatoryAuditThatRanNothingIsMissingEvidence(t *testing.T) {
	for _, state := range []model.State{model.StateError, model.StateSkipped} {
		run := baseRun()
		run.Audits = append(run.Audits, model.AuditResult{ID: "RG-02", Slug: "quality", Mandatory: true, Selected: true, State: state,
			Controls: []model.ControlResult{{ID: "RG-02.C1", Method: "tool", State: state}}})
		if g := eval(t, run, "production", nil); g.Decision != model.DecisionBlocked {
			t.Fatalf("%s: got %s %+v", state, g.Decision, g.Reasons)
		}
	}
}

func TestDisabledToolOfMandatoryAuditIsARelaxation(t *testing.T) {
	cfg, err := config.Parse([]byte("version: 1\ntools:\n  disabled: [osv-scanner]\n"))
	if err != nil {
		t.Fatal(err)
	}
	g := eval(t, baseRun(), "standard", cfg)
	if g.Decision != model.DecisionReadyConditions || !strings.Contains(strings.Join(g.Conditions, " "), "osv-scanner") {
		t.Fatalf("got %s %v", g.Decision, g.Conditions)
	}
}

func TestHeuristicHighDoesNotBlockUnderHighAssurance(t *testing.T) {
	run := baseRun()
	run.Score.Coverage = 1
	run.Findings = []model.Finding{{ID: "H", Severity: model.SeverityHigh, Kind: model.KindHeuristic, Status: model.StatusNeedsReview}}
	if g := eval(t, run, "high-assurance", nil); g.Decision == model.DecisionBlocked {
		t.Fatalf("a heuristic signal must not block on its own: %+v", g.Reasons)
	}
}

func TestReplacingSemgrepDefaultsIsARelaxation(t *testing.T) {
	cfg, err := config.Parse([]byte("version: 1\ntools:\n  semgrep:\n    registry_rulesets: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if g := eval(t, baseRun(), "standard", cfg); !strings.Contains(strings.Join(g.Conditions, " "), "p/default") {
		t.Fatalf("got %v", g.Conditions)
	}
}

func TestAnInconclusiveReviewAloneDoesNotCountAsEvidence(t *testing.T) {
	run := baseRun()
	run.Audits = append(run.Audits, model.AuditResult{ID: "RG-02", Slug: "quality", Mandatory: true, Selected: true, State: model.StateInconclusive,
		Controls: []model.ControlResult{
			{ID: "RG-02.C1", Method: "tool", State: model.StateNotExecuted},
			{ID: "RG-02.C5", Method: "agent", State: model.StateInconclusive},
		}})
	if g := eval(t, run, "standard", nil); g.Decision != model.DecisionInconclusive {
		t.Fatalf("standard: got %s", g.Decision)
	}
	if g := eval(t, run, "production", nil); g.Decision != model.DecisionBlocked {
		t.Fatalf("production: got %s", g.Decision)
	}
}
