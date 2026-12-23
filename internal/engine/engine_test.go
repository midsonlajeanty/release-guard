package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/pentest"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
)

func finding(tool, rule, path string, line int, sev model.Severity, control string, cwe ...string) model.Finding {
	fp := hash(tool, rule, path, string(rune(line)))
	f := model.Finding{
		ID: "RGF-" + fp[:12], Fingerprint: fp, RuleID: rule, Tool: tool, Severity: sev, ControlID: control,
		Kind: model.KindDetected, Status: model.StatusOpen, Confidence: model.ConfidenceMedium,
		Location: model.Location{Path: path, StartLine: line},
	}
	for _, c := range cwe {
		f.References = append(f.References, model.Reference{Standard: "CWE", ID: c})
	}
	f.Occurrences = []model.Occurrence{{Tool: tool, RuleID: rule, Fingerprint: fp, Severity: sev, Location: f.Location}}
	return f
}

func TestDedupeMergesSameLineSharedCWE(t *testing.T) {
	in := []model.Finding{
		finding("semgrep", "rg.python.sql-string-format", "app.py", 20, model.SeverityHigh, "RG-05.C2", "89"),
		finding("bandit", "bandit.B608", "app.py", 20, model.SeverityMedium, "RG-05.C3", "89"),
		finding("bandit", "bandit.B608", "app.py", 21, model.SeverityMedium, "RG-05.C3", "89"),
		finding("ruff", "ruff.E501", "app.py", 20, model.SeverityLow, "RG-02.C1"),
	}
	out := dedupe(in)
	if len(out) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(out))
	}
	m := out[0]
	if len(m.Occurrences) != 2 || m.Severity != model.SeverityHigh || m.Confidence != model.ConfidenceHigh {
		t.Fatalf("bad merge: %+v", m)
	}
	if !strings.Contains(strings.Join(m.RelatedControls, ","), "RG-05.C3") {
		t.Fatal("merged finding must keep the other control as related")
	}
	again := dedupe(in)
	if again[0].Fingerprint != m.Fingerprint {
		t.Fatal("merged fingerprint must be stable")
	}
}

func TestDedupeNeverMergesAcrossFiles(t *testing.T) {
	out := dedupe([]model.Finding{
		finding("semgrep", "r", "a.py", 1, model.SeverityHigh, "RG-05.C2", "89"),
		finding("bandit", "r", "b.py", 1, model.SeverityHigh, "RG-05.C3", "89"),
	})
	if len(out) != 2 {
		t.Fatal("findings in different files must stay separate")
	}
}

func TestHeuristicUpgradedWhenConfirmedByTool(t *testing.T) {
	h := finding("rg-integrity", "rg.integrity.x", "a.py", 3, model.SeverityHigh, "RG-05.C2", "287")
	h.Kind, h.Status = model.KindHeuristic, model.StatusNeedsReview
	d := finding("semgrep", "s", "a.py", 3, model.SeverityMedium, "RG-05.C2", "287")
	out := dedupe([]model.Finding{h, d})
	if len(out) != 1 || out[0].Kind != model.KindDetected || out[0].Status != model.StatusOpen {
		t.Fatalf("expected detected merge, got %+v", out)
	}
}

func TestExceptions(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	merged := dedupe([]model.Finding{
		finding("semgrep", "rg.python.sql-string-format", "app.py", 20, model.SeverityHigh, "RG-05.C2", "89"),
		finding("bandit", "bandit.B608", "app.py", 20, model.SeverityMedium, "RG-05.C3", "89"),
	})
	other := finding("gitleaks", "gitleaks.generic-api-key", "tests/fixtures/x.py", 1, model.SeverityHigh, "RG-05.C1")
	fs := append(merged, other)
	applied := applyExceptions(fs, []model.RiskAcceptance{
		{ID: "E1", RuleID: "bandit.B608", Owner: "o", Justification: "j", Expires: "2026-12-31"},
		{ID: "E3", RuleID: "rg.python.sql-string-format", Path: "app.py", Owner: "o", Justification: "j", Expires: "2026-12-31"},
		{ID: "E2", Path: "tests/**", Owner: "o", Justification: "j", Expires: "2026-01-01"},
	}, now)
	if len(applied) != 2 || fs[0].Status != model.StatusAcceptedRisk {
		t.Fatalf("exceptions for every merged rule must accept the finding: %+v", fs[0])
	}
	if fs[1].Status != model.StatusOpen {
		t.Fatal("expired exception must not apply")
	}
}

func TestAcceptingOneRuleKeepsTheOtherRulesOfAMergedFindingOpen(t *testing.T) {
	fs := dedupe([]model.Finding{
		finding("semgrep", "sql-injection", "app.py", 20, model.SeverityCritical, "RG-05.C2", "89"),
		finding("bandit", "bandit.B101", "app.py", 20, model.SeverityLow, "RG-05.C3", "703"),
	})
	if len(fs) != 1 {
		t.Fatalf("want one merged finding, got %d", len(fs))
	}
	accept := model.RiskAcceptance{ID: "E", RuleID: "bandit.B101", Owner: "o", Justification: "j", Expires: "2099-01-01"}
	if applied := applyExceptions(fs, []model.RiskAcceptance{accept}, time.Now()); len(applied) != 0 || !fs[0].Status.IsOpen() {
		t.Fatalf("accepting an assert hid a critical injection: %+v", fs[0])
	}
	accept.RuleID, accept.Fingerprint = "", fs[0].ID
	if applied := applyExceptions(fs, []model.RiskAcceptance{accept}, time.Now()); len(applied) != 1 || fs[0].Status != model.StatusAcceptedRisk {
		t.Fatal("an exception naming the merged finding must accept it")
	}
}

func TestFindingTextIsRedacted(t *testing.T) {
	raw := tools.RawFinding{RuleID: "bandit.B105", Title: "Possible hardcoded password: 'hunter2secret'", Description: "Possible hardcoded password: 'hunter2secret'", Severity: model.SeverityLow}
	f := toFinding(&Plan{}, toolResult{}, raw, "RG-05.C3", nil, newLineCache(t.TempDir()))
	if text := f.Title + f.Description + f.Occurrences[0].Title; strings.Contains(text, "hunter2secret") {
		t.Fatalf("secret kept: %s", text)
	}
}

func TestMarkNew(t *testing.T) {
	a := finding("t", "r1", "a", 1, model.SeverityLow, "c")
	b := finding("t", "r2", "a", 2, model.SeverityLow, "c")
	fs := []model.Finding{a, b}
	markNew(fs, &model.AuditRun{Findings: []model.Finding{a}})
	if fs[0].New == nil || *fs[0].New || fs[1].New == nil || !*fs[1].New {
		t.Fatal("baseline comparison failed")
	}
}

func TestAuditScore(t *testing.T) {
	if s := auditScore("RG-05", nil); s != 100 {
		t.Fatalf("clean audit should score 100, got %v", s)
	}
	crit := finding("t", "r", "a", 1, model.SeverityCritical, "RG-05.C1")
	crit.AuditID = "RG-05"
	low := crit
	low.Severity = model.SeverityLow
	if auditScore("RG-05", []model.Finding{crit}) >= auditScore("RG-05", []model.Finding{low}) {
		t.Fatal("critical must cost more than low")
	}
	many := make([]model.Finding, 200)
	for i := range many {
		many[i] = low
	}
	if s := auditScore("RG-05", many); s < 70 {
		t.Fatalf("low findings are capped, got %v", s)
	}
}

func TestReviewValidation(t *testing.T) {
	bad := []string{
		`{"reviewer":"","controls":[]}`,
		`{"reviewer":"agent:x","controls":[{"id":"RG-05.C1","state":"PASS","summary":"no secrets"}]}`,
		`{"reviewer":"agent:x","controls":[{"id":"RG-01.C1","state":"NOT_APPLICABLE","summary":"s"}]}`,
		`{"reviewer":"agent:x","findings":[{"control_id":"RG-01.C1","title":"t","severity":"high","confidence":"high","path":"../etc/passwd"}]}`,
		`{"reviewer":"agent:x","grant":"network"}`,
		`{"reviewer":"agent:x","controls":[{"id":"RG-05.C5","state":"FAIL","summary":"s"}],"findings":[{"control_id":"RG-05.C5","title":"t","severity":"info","confidence":"high"}]}`,
		`{"reviewer":"agent:x","controls":[{"id":"RG-05.C5","state":"FAIL","summary":"injection found"}]}`,
	}
	for _, doc := range bad {
		if _, err := ParseReview([]byte(doc)); err == nil {
			t.Errorf("expected rejection: %s", doc)
		}
	}
	good := `{"reviewer":"agent:architecture-auditor","controls":[{"id":"RG-01.C1","state":"PASS","summary":"No cycles between packages"}],"findings":[{"control_id":"RG-01.C2","title":"Handler talks to the database directly","severity":"medium","confidence":"medium","path":"app.py","line":18}]}`
	r, err := ParseReview([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := RecordReview(root, r, model.Revision{Commit: "abc"}); err != nil {
		t.Fatal(err)
	}
	all, err := LoadReviews(root)
	if err != nil || len(all.Items) != 1 || all.Items[0].Revision != "abc@" {
		t.Fatalf("review not stored: %+v %v", all, err)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	root := t.TempDir()
	s := Store{Root: root}
	run := &model.AuditRun{SchemaVersion: model.SchemaVersion, RunID: "20260101T000000Z-abc123"}
	if _, err := s.CreateRun(run.RunID); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(run); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load("latest")
	if err != nil || got.RunID != run.RunID {
		t.Fatalf("load latest: %v", err)
	}
	gi, err := os.ReadFile(filepath.Join(root, StateDir, ".gitignore"))
	if err != nil || !strings.Contains(string(gi), "*") {
		t.Fatal("state directory must ignore itself")
	}
	if _, err := s.Load("../../etc"); err == nil {
		t.Fatal("expected error for missing run")
	}
}

func TestTriageOnlySettlesHeuristics(t *testing.T) {
	h := finding("rg-integrity", "rg.integrity.x", "a.py", 3, model.SeverityHigh, "RG-03.C4")
	h.Kind, h.Status = model.KindHeuristic, model.StatusNeedsReview
	d := finding("semgrep", "s", "b.py", 3, model.SeverityHigh, "RG-05.C2")
	fs := []model.Finding{h, d}
	rs := &Reviews{Items: []Review{{Reviewer: "agent:x", Revision: "abc@", Triage: []Triage{
		{Finding: h.ID, Status: model.StatusFalsePositive, Reason: "test helper"},
		{Finding: d.ID, Status: model.StatusFalsePositive, Reason: "trust me"},
	}}}}
	if n := rs.applyTriage(model.Revision{Commit: "abc"}, fs); n != 1 {
		t.Fatalf("expected one triaged finding, got %d", n)
	}
	if fs[0].Status != model.StatusFalsePositive || fs[1].Status != model.StatusOpen {
		t.Fatalf("detected findings must stay open: %s %s", fs[0].Status, fs[1].Status)
	}
	if _, err := ParseReview([]byte(`{"reviewer":"a","findings":[{"control_id":"RG-01.C1","title":"t","severity":"low","confidence":"banana"}]}`)); err == nil {
		t.Fatal("invalid confidence must be rejected")
	}
}

func TestTreeFingerprintChangesWithContent(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "a.py")
	os.WriteFile(p, []byte("x = 1\n"), 0o600)
	before := treeFingerprint(root)
	os.WriteFile(p, []byte("x = 22\n"), 0o600)
	if treeFingerprint(root) == before {
		t.Fatal("an edit must invalidate reviews of an unversioned tree")
	}
}

func TestAuditWithToolErrorIsNotPass(t *testing.T) {
	pa := PlannedAudit{Selected: true, Applicable: true}
	state, reason := auditState(pa, []model.ControlResult{{State: model.StatePass}, {State: model.StateError}})
	if state != model.StateInconclusive || reason == "" {
		t.Fatalf("got %s %q", state, reason)
	}
}

func TestUnanalyzedFilesPreventAPass(t *testing.T) {
	pc := PlannedControl{Tools: []string{"semgrep"}}
	exec := model.ToolExecution{Tool: "semgrep", Status: model.ExecOK}
	if state, _ := toolControlState(pc, map[string]model.ToolExecution{"semgrep": exec}); state != model.StatePass {
		t.Fatalf("complete analysis: %s", state)
	}
	exec.Unanalyzed = []model.FileIssue{{Path: "a.py", Reason: "syntax error"}}
	state, reason := toolControlState(pc, map[string]model.ToolExecution{"semgrep": exec})
	if state != model.StateWarning || !strings.Contains(reason, "a.py") {
		t.Fatalf("got %s %q", state, reason)
	}
}

func TestDedupeKeepsDistinctProblemsOfOneTool(t *testing.T) {
	out := dedupe([]model.Finding{
		finding("trivy", "trivy.KSV-0014", "k8s/d.yaml", 15, model.SeverityHigh, "RG-16.C4"),
		finding("trivy", "trivy.KSV-0017", "k8s/d.yaml", 15, model.SeverityHigh, "RG-16.C4"),
		finding("kube-linter", "kube-linter.privileged-container", "k8s/d.yaml", 0, model.SeverityHigh, "RG-16.C7"),
	})
	if len(out) != 2 {
		t.Fatalf("got %d findings, want read-only root and privileged kept apart, privileged confirmed by both tools", len(out))
	}
}

func TestActiveToolsNeverRunTwice(t *testing.T) {
	perms := model.Permissions{Network: model.NetworkMetadata}
	for _, a := range []tools.Adapter{pentest.FuzzAdapter{}, pentest.PageAdapter{}, pentest.Adapter{}} {
		if def := a.Definition(); usesNetwork(PlannedTool{Definition: def}, perms) {
			t.Errorf("%s would be retried", def.ID)
		}
	}
}

func TestHeaderMissingForProbeAndCrawlIsOneFinding(t *testing.T) {
	const page = "http://127.0.0.1:3000"
	out := dedupe([]model.Finding{
		finding("rg-http-probe", "rg.probe.missing-csp", page, 0, model.SeverityMedium, "RG-08.C1"),
		finding("rg-http-probe", "rg.probe.missing-nosniff", page, 0, model.SeverityLow, "RG-08.C1"),
		finding("zap", "zap.10038-1", page, 0, model.SeverityMedium, "RG-08.C2"),
		finding("zap", "zap.10017", page, 0, model.SeverityLow, "RG-08.C2"),
	})
	if len(out) != 3 {
		t.Fatalf("want 3 findings, got %d: %+v", len(out), out)
	}
}

func reviewPlan(ids ...string) *Plan {
	var controls []PlannedControl
	for _, id := range ids {
		_, c, _ := catalog.MustLoad().Control(id)
		controls = append(controls, PlannedControl{Control: c})
	}
	return &Plan{Revision: model.Revision{Commit: "abc"}, Audits: []PlannedAudit{{Selected: true, Applicable: true, Controls: controls}}}
}

func TestStoredReviewsAreValidatedWhenApplied(t *testing.T) {
	p := reviewPlan("RG-05.C1", "RG-05.C5")
	cases := map[string]Review{
		"tool control":  {Reviewer: "agent:x", Kind: "agent", Controls: []ReviewControl{{ID: "RG-05.C1", State: model.StatePass, Summary: "s"}}},
		"invalid state": {Reviewer: "agent:x", Kind: "agent", Controls: []ReviewControl{{ID: "RG-05.C5", State: "GREAT", Summary: "s"}}},
		"forged manual": {Reviewer: "agent:x", Kind: "manual", Controls: []ReviewControl{{ID: "RG-05.C5", State: model.StatePass, Summary: "s"}}},
	}
	for name, r := range cases {
		r.Revision = p.Revision.Key()
		attest := map[string]attestation{}
		if _, err := (&Reviews{Items: []Review{r}}).apply(p, attest); err == nil || len(attest) != 0 {
			t.Errorf("%s: applied a review that record would refuse (err %v, attest %v)", name, err, attest)
		}
	}
	old := Review{Reviewer: "agent:x", Kind: "agent", Revision: "other@", Controls: []ReviewControl{{ID: "RG-05.C1", State: model.StatePass, Summary: "s"}}}
	if _, err := (&Reviews{Items: []Review{old}}).apply(p, map[string]attestation{}); err != nil {
		t.Errorf("reviews of other revisions must not stop the run: %v", err)
	}
}

func TestRecordingAReviewTwiceCountsItsFindingsOnce(t *testing.T) {
	p := reviewPlan("RG-05.C5")
	r := Review{Reviewer: "agent:x", Kind: "agent", Revision: p.Revision.Key(), Findings: []ReviewFinding{{ControlID: "RG-05.C5", Title: "t", Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Path: "a.go", Line: 3}}}
	out, err := (&Reviews{Items: []Review{r, r}}).apply(p, map[string]attestation{})
	if err != nil || len(out) != 1 {
		t.Fatalf("expected one finding, got %d (%v)", len(out), err)
	}
	raised := r
	raised.Findings = []ReviewFinding{r.Findings[0]}
	raised.Findings[0].Severity = model.SeverityCritical
	out, err = (&Reviews{Items: []Review{r, raised}}).apply(p, map[string]attestation{})
	if err != nil || len(out) != 1 || out[0].Severity != model.SeverityCritical {
		t.Fatalf("a later review must be able to raise the severity: %+v %v", out, err)
	}
}

func TestLowFindingNeverSoftensAFail(t *testing.T) {
	low := finding("agent:x", "review.RG-05.C5", "a.go", 3, model.SeverityLow, "RG-05.C5")
	if got := withFindings(model.StateFail, []model.Finding{low}); got != model.StateFail {
		t.Fatalf("FAIL became %s", got)
	}
	if got := withFindings(model.StatePass, []model.Finding{low}); got != model.StateWarning {
		t.Fatalf("PASS with a low finding became %s", got)
	}
}

func TestLinkedStateDirIsRefused(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, StateDir)); err != nil {
		t.Skip(err)
	}
	if _, err := (Store{Root: root}).CreateRun("20261220T000000Z-abcdef"); err == nil {
		t.Fatal("a run was written through a linked state directory")
	}
	if _, err := LoadReviews(root); err == nil {
		t.Fatal("reviews were read through a linked state directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("files written outside the project: %v", entries)
	}
	if IsRunRef("../../etc/run.json") || !IsRunRef("latest") || !IsRunRef("20261220T000000Z-abcdef") {
		t.Fatal("run references must be latest or a run id")
	}
}

func TestLineCacheSkipsHugeFiles(t *testing.T) {
	root := t.TempDir()
	big := strings.Repeat("x = 1\n", maxCachedFile/6+10)
	if err := os.WriteFile(filepath.Join(root, "big.py"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "small.py"), []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newLineCache(root)
	if c.get("big.py", 1) != "" || c.get("small.py", 2) != "b" {
		t.Fatal("huge files must stay out of the line cache, small ones must be read")
	}
}

func TestRecordRefusesAMismatchedKind(t *testing.T) {
	if _, err := ParseReview([]byte(`{"reviewer":"agent:x","kind":"manual","controls":[{"id":"RG-05.C5","state":"PASS","summary":"s"}]}`)); err == nil {
		t.Fatal("a kind that does not match the reviewer must be refused at record time")
	}
}

func TestRecordedReviewIsRedacted(t *testing.T) {
	root := t.TempDir()
	key := "AKIA" + "ABCDEFGHIJKLMNOP"
	r := Review{Reviewer: "agent:x", Findings: []ReviewFinding{{ControlID: "RG-05.C5", Title: "key " + key, Severity: model.SeverityLow, Confidence: model.ConfidenceHigh}}}
	if err := RecordReview(root, r, model.Revision{Commit: "abc"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(reviewsPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), key) {
		t.Fatal("reviews.json kept a secret")
	}
}

func TestLinkedRunsDirAndForgedLatestAreRefused(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(root, StateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, StateDir, "runs")); err != nil {
		t.Skip(err)
	}
	if _, err := (Store{Root: root}).CreateRun("20261220T000000Z-abcdef"); err == nil {
		t.Fatal("a run was written through a linked runs directory")
	}
	if err := os.Remove(filepath.Join(root, StateDir, "runs")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, StateDir, "latest"), []byte("../../x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Store{Root: root}).Load("latest"); err == nil || !strings.Contains(err.Error(), "run id") {
		t.Fatalf("a forged latest file was followed: %v", err)
	}
}

func BenchmarkDedupeManyFindingsInOneFile(b *testing.B) {
	in := make([]model.Finding, 5000)
	for i := range in {
		in[i] = finding("semgrep", fmt.Sprintf("rule.%d", i), "big.js", i, model.SeverityLow, "RG-05.C2")
	}
	b.ResetTimer()
	for b.Loop() {
		dedupe(in)
	}
}

func TestPrivateModeLeavesOpenSourceControlsOut(t *testing.T) {
	root := t.TempDir()
	for rel, body := range map[string]string{"main.go": "package main\n", ".github/workflows/ci.yml": "on: push\njobs: {}\n", "go.mod": "module x\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state := func(private bool) map[string]model.State {
		p, err := BuildPlan(context.Background(), Options{Root: root, GitHubRepo: "o/r", Private: private, Permissions: model.Permissions{Network: model.NetworkOff}})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]model.State{}
		for _, a := range p.Audits {
			for _, c := range a.Controls {
				out[c.Control.ID] = c.State
			}
		}
		return out
	}
	public, private := state(false), state(true)
	for _, id := range []string{"RG-16.C8", "RG-19.C1"} {
		if public[id] == model.StateNotApplicable || private[id] != model.StateNotApplicable {
			t.Errorf("%s: public %s, private %s", id, public[id], private[id])
		}
	}
	if private["RG-04.C11"] == model.StateNotApplicable {
		t.Error("signed releases still matter for a private project")
	}
}
