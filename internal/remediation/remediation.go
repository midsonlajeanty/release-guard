package remediation

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type Item struct {
	ID       string `json:"id"`
	Location string `json:"location"`
	Severity string `json:"severity"`
}

type Task struct {
	ID                 string   `json:"id"`
	Priority           int      `json:"priority"`
	Kind               string   `json:"kind"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	AuditID            string   `json:"audit_id"`
	RuleID             string   `json:"rule_id"`
	Findings           []Item   `json:"findings"`
	Recommendation     string   `json:"recommendation"`
	AcceptanceCriteria []string `json:"acceptance_criteria"`
	Verification       string   `json:"verification"`
}

type ReviewTask struct {
	ControlID string `json:"control_id"`
	Title     string `json:"title"`
	Reason    string `json:"reason"`
	Mandatory bool   `json:"mandatory"`
}

type Plan struct {
	RunID       string       `json:"run_id"`
	Revision    string       `json:"revision"`
	Decision    string       `json:"decision"`
	GeneratedAt time.Time    `json:"generated_at"`
	Tasks       []Task       `json:"tasks"`
	Reviews     []ReviewTask `json:"reviews"`
	Notes       []string     `json:"notes"`
}

func Build(run *model.AuditRun) Plan {
	groups := map[string][]model.Finding{}
	var keys []string
	for _, f := range run.Findings {
		if !f.Status.IsOpen() || f.Severity == model.SeverityInfo {
			continue
		}
		k := f.RuleID
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], f)
	}
	var tasks []Task
	for _, k := range keys {
		fs := groups[k]
		lead := fs[0]
		for _, f := range fs {
			if f.Severity.Rank() > lead.Severity.Rank() {
				lead = f
			}
		}
		kind := "fix"
		switch lead.Kind {
		case model.KindHeuristic:
			kind = "triage"
		case model.KindReview:
			kind = "confirm-and-fix"
		}
		t := Task{
			Kind: kind, Title: lead.Title, Severity: string(lead.Severity), AuditID: lead.AuditID, RuleID: k,
			Recommendation: lead.Recommendation,
			Verification:   "releaseguard verify --run " + run.RunID,
		}
		for _, f := range fs {
			loc := f.Location.Path
			if f.Location.StartLine > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Location.StartLine)
			}
			t.Findings = append(t.Findings, Item{ID: f.ID, Location: loc, Severity: string(f.Severity)})
		}
		t.AcceptanceCriteria = criteria(lead, len(fs))
		t.Priority = priority(lead)
		tasks = append(tasks, t)
	}
	sort.SliceStable(tasks, func(i, j int) bool {
		if tasks[i].Priority != tasks[j].Priority {
			return tasks[i].Priority < tasks[j].Priority
		}
		return len(tasks[i].Findings) > len(tasks[j].Findings)
	})
	for i := range tasks {
		tasks[i].ID = fmt.Sprintf("T%02d", i+1)
	}
	var reviews []ReviewTask
	for _, a := range run.Audits {
		if !a.Selected {
			continue
		}
		for _, c := range a.Controls {
			if c.State == model.StateNotExecuted && (c.Method == "agent" || c.Method == "manual") {
				reviews = append(reviews, ReviewTask{ControlID: c.ID, Title: c.Title, Reason: c.Reason, Mandatory: a.Mandatory})
			}
		}
	}
	return Plan{
		RunID: run.RunID, Revision: run.Revision.String(), Decision: string(run.Gate.Decision), GeneratedAt: time.Now().UTC(),
		Tasks: tasks, Reviews: reviews,
		Notes: []string{
			"Audit, correction and verification are separate steps: apply fixes only after the owner approves the task.",
			"Heuristic findings start with triage: confirm or record them as false positives before changing code.",
			"Re-run `releaseguard verify` after fixing; a task is done only when its findings disappear on a new revision.",
		},
	}
}

func priority(f model.Finding) int {
	p := (4 - f.Severity.Rank()) * 10
	if f.Kind == model.KindHeuristic {
		p += 5
	}
	if f.Confidence == model.ConfidenceLow {
		p += 2
	}
	return p
}

func criteria(f model.Finding, n int) []string {
	out := []string{fmt.Sprintf("The %d finding(s) of rule %s are absent from a `releaseguard verify` run on the fixed revision.", n, f.RuleID)}
	switch {
	case strings.HasPrefix(f.RuleID, "gitleaks."), strings.HasPrefix(f.RuleID, "rg.config.env-file"):
		out = append(out, "Every exposed credential is rotated at its provider; removing it from the code alone is not enough.", "If the secret is in git history, history is rewritten or the secret is considered compromised.")
	case strings.HasPrefix(f.RuleID, "osv."):
		out = append(out, "The lockfile resolves to a fixed version and the test suite passes after the upgrade.")
	case f.AuditID == "RG-05" || f.AuditID == "RG-06":
		out = append(out, "A regression test reproduces the vulnerable input and now passes.")
	case f.Kind == model.KindHeuristic:
		out = append(out, "A reviewer either fixes the code or records the signal as a false positive with a reason.")
	}
	return out
}

func Markdown(w io.Writer, p Plan) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Remediation plan\n\nRun `%s`, revision `%s`, current decision **%s**.\n\n", p.RunID, p.Revision, strings.ReplaceAll(p.Decision, "_", " "))
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	if len(p.Tasks) == 0 {
		b.WriteString("\nNo open finding above info severity.\n")
	}
	for _, t := range p.Tasks {
		fmt.Fprintf(&b, "\n## %s [%s] %s\n\n- Kind: %s\n- Audit: %s, rule `%s`\n", t.ID, t.Severity, t.Title, t.Kind, t.AuditID, t.RuleID)
		if t.Recommendation != "" {
			fmt.Fprintf(&b, "- Recommendation: %s\n", t.Recommendation)
		}
		b.WriteString("- Locations:\n")
		for i, f := range t.Findings {
			if i == 25 {
				fmt.Fprintf(&b, "  - ... %d more\n", len(t.Findings)-25)
				break
			}
			fmt.Fprintf(&b, "  - `%s` (%s)\n", f.Location, f.ID)
		}
		b.WriteString("- Acceptance criteria:\n")
		for _, c := range t.AcceptanceCriteria {
			fmt.Fprintf(&b, "  - %s\n", c)
		}
		fmt.Fprintf(&b, "- Verify with: `%s`\n", t.Verification)
	}
	if len(p.Reviews) > 0 {
		b.WriteString("\n## Reviews still required\n\nThese controls need an agent or human review, recorded with `releaseguard record`:\n\n")
		for _, r := range p.Reviews {
			m := ""
			if r.Mandatory {
				m = " (mandatory audit)"
			}
			fmt.Fprintf(&b, "- %s %s%s\n", r.ControlID, r.Title, m)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

type Outcome struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Location string `json:"location"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
}

type Verification struct {
	BaselineRun  string    `json:"baseline_run"`
	VerifyRun    string    `json:"verify_run"`
	BaselineRev  string    `json:"baseline_revision"`
	VerifyRev    string    `json:"verify_revision"`
	VerifiedAt   time.Time `json:"verified_at"`
	Verified     int       `json:"verified"`
	StillOpen    int       `json:"still_open"`
	Unverified   int       `json:"unverified"`
	Accepted     int       `json:"accepted"`
	New          int       `json:"new"`
	NewBlocking  int       `json:"new_blocking"`
	Decision     string    `json:"decision"`
	Outcomes     []Outcome `json:"outcomes"`
	SameRevision bool      `json:"same_revision"`
}

func Verify(base, current *model.AuditRun, exclude []string) Verification {
	v := Verification{BaselineRun: base.RunID, VerifyRun: current.RunID, BaselineRev: base.Revision.String(), VerifyRev: current.Revision.String(),
		VerifiedAt: time.Now().UTC(), Decision: string(current.Gate.Decision), SameRevision: base.Revision.String() == current.Revision.String()}
	present, closed := map[string]bool{}, map[string]model.FindingStatus{}
	for _, f := range current.Findings {
		fps := []string{f.Fingerprint}
		for _, o := range f.Occurrences {
			fps = append(fps, o.Fingerprint)
		}
		for _, fp := range fps {
			if f.Status.IsOpen() {
				present[fp] = true
			} else {
				closed[fp] = f.Status
			}
		}
	}
	reviewedPass, ran := map[string]bool{}, map[string]bool{}
	for _, a := range current.Audits {
		for _, c := range a.Controls {
			if c.State == model.StatePass && c.Attested != "" {
				reviewedPass[c.ID] = true
			}
			ran[c.ID] = c.State.Executed()
		}
	}
	ranOK, unread := map[string]bool{}, map[string]bool{}
	for _, e := range current.Executions {
		if e.Status == model.ExecOK {
			ranOK[e.Tool] = true
		}
		for _, u := range e.Unanalyzed {
			unread[e.Tool+"|"+u.Path] = true
		}
	}
	for _, f := range base.Findings {
		if !f.Status.IsOpen() || f.Severity == model.SeverityInfo {
			continue
		}
		loc := f.Location.Path
		if f.Location.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.StartLine)
		}
		o := Outcome{ID: f.ID, Title: f.Title, Severity: string(f.Severity), Location: loc}
		still, status := present[f.Fingerprint], closed[f.Fingerprint]
		for _, occ := range f.Occurrences {
			still = still || present[occ.Fingerprint]
			if status == "" {
				status = closed[occ.Fingerprint]
			}
		}
		allRan, allRead := true, true
		for _, occ := range f.Occurrences {
			if !ranOK[occ.Tool] {
				allRan = false
			}
			if unread[occ.Tool+"|"+occ.Location.Path] {
				allRead = false
			}
		}
		switch {
		case still:
			o.Status = "still_open"
			v.StillOpen++
		case status != "":
			o.Status, o.Reason = "accepted", "still detected but now "+string(status)+"; not a fix"
			v.Accepted++
		case f.Source == model.SourceAgent || f.Source == model.SourceManual:
			if reviewedPass[f.ControlID] {
				o.Status = "verified"
				v.Verified++
				break
			}
			o.Status, o.Reason = "unverified", "reported by a review; needs a new review to close"
			v.Unverified++
		case discovery.Excluded(f.Location.Path, exclude):
			o.Status, o.Reason = "unverified", "its file is now excluded from the audit"
			v.Unverified++
		case f.ControlID != "" && !ran[f.ControlID]:
			o.Status, o.Reason = "unverified", "its control did not run in this audit"
			v.Unverified++
		case !allRan:
			o.Status, o.Reason = "unverified", "the tool that reported it did not run successfully"
			v.Unverified++
		case !allRead:
			o.Status, o.Reason = "unverified", "the tool that reported it can no longer read the file"
			v.Unverified++
		default:
			o.Status = "verified"
			v.Verified++
		}
		v.Outcomes = append(v.Outcomes, o)
	}
	for _, f := range current.Findings {
		if f.New != nil && *f.New && f.Status.IsOpen() && f.Severity != model.SeverityInfo {
			v.New++
			if f.Kind != model.KindHeuristic && f.Severity.Rank() >= model.SeverityMedium.Rank() {
				v.NewBlocking++
			}
			loc := f.Location.Path
			if f.Location.StartLine > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Location.StartLine)
			}
			v.Outcomes = append(v.Outcomes, Outcome{ID: f.ID, Title: f.Title, Severity: string(f.Severity), Location: loc, Status: "new"})
		}
	}
	return v
}

func SaveVerification(dir string, v Verification) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "verification.json"), data, 0o600)
}

func PrintVerification(w io.Writer, v Verification) {
	fmt.Fprintf(w, "\nVerification of run %s (revision %s) by run %s (revision %s)\n", v.BaselineRun, v.BaselineRev, v.VerifyRun, v.VerifyRev)
	fmt.Fprintf(w, "  verified fixed  %d\n  still open      %d\n  unverified      %d\n  accepted        %d\n  new             %d (%d medium or above)\n  decision now    %s\n",
		v.Verified, v.StillOpen, v.Unverified, v.Accepted, v.New, v.NewBlocking, strings.ReplaceAll(v.Decision, "_", " "))
	if v.SameRevision && v.StillOpen > 0 {
		fmt.Fprintln(w, "  note: the revision did not change; commit the fixes before verifying.")
	}
	for _, o := range v.Outcomes {
		if o.Status == "verified" {
			continue
		}
		fmt.Fprintf(w, "  %-11s %-8s %s %s  %s\n", o.Status, o.Severity, o.ID, o.Title, o.Location)
	}
}
