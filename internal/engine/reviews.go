package engine

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/gitx"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/redact"
)

const maxReviewBytes = 4 << 20

type ReviewControl struct {
	ID       string      `json:"id"`
	State    model.State `json:"state"`
	Summary  string      `json:"summary"`
	Evidence []string    `json:"evidence,omitempty"`
}

type ReviewFinding struct {
	ControlID      string            `json:"control_id"`
	Title          string            `json:"title"`
	Description    string            `json:"description,omitempty"`
	Severity       model.Severity    `json:"severity"`
	Confidence     model.Confidence  `json:"confidence"`
	Path           string            `json:"path,omitempty"`
	Line           int               `json:"line,omitempty"`
	Recommendation string            `json:"recommendation,omitempty"`
	References     []model.Reference `json:"references,omitempty"`
}

type Triage struct {
	Finding string              `json:"finding"`
	Status  model.FindingStatus `json:"status"`
	Reason  string              `json:"reason"`
}

type Review struct {
	Reviewer   string          `json:"reviewer"`
	Kind       string          `json:"kind,omitempty"`
	Revision   string          `json:"revision,omitempty"`
	RecordedAt time.Time       `json:"recorded_at,omitempty"`
	Controls   []ReviewControl `json:"controls,omitempty"`
	Findings   []ReviewFinding `json:"findings,omitempty"`
	Triage     []Triage        `json:"triage,omitempty"`
	Seal       string          `json:"seal,omitempty"`
}

type Reviews struct {
	Items []Review `json:"reviews"`
}

type attestation struct {
	state    model.State
	reviewer string
	summary  string
}

func reviewsPath(root string) string { return filepath.Join(root, StateDir, "reviews.json") }

func LoadReviews(root string) (*Reviews, error) {
	if err := checkStateDir(root); err != nil {
		return nil, err
	}
	data, err := readStateFile(reviewsPath(root), maxReviewsSize)
	if errors.Is(err, fs.ErrNotExist) {
		return &Reviews{}, nil
	}
	if err != nil {
		return nil, err
	}
	var r Reviews
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", reviewsPath(root), err)
	}
	return &r, nil
}

func ParseReview(data []byte) (Review, error) {
	if len(data) > maxReviewBytes {
		return Review{}, fmt.Errorf("review exceeds %d bytes", maxReviewBytes)
	}
	var r Review
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Review{}, fmt.Errorf("invalid review JSON: %w", err)
	}
	return r, r.Validate()
}

func (r Review) Validate() error {
	cat := catalog.MustLoad()
	var errs []string
	if strings.TrimSpace(r.Reviewer) == "" {
		errs = append(errs, "reviewer is required (for example agent:application-security-auditor or human:jane)")
	}
	if r.Kind != "" && r.Kind != reviewerKind(r.Reviewer) {
		errs = append(errs, fmt.Sprintf("kind %q does not match the reviewer; leave it out", r.Kind))
	}
	allowed := map[model.State]bool{model.StatePass: true, model.StateFail: true, model.StateWarning: true, model.StateInconclusive: true}
	withFinding, failing := map[string]bool{}, map[string]bool{}
	for _, f := range r.Findings {
		withFinding[f.ControlID] = true
		if f.Severity.Rank() > model.SeverityInfo.Rank() {
			failing[f.ControlID] = true
		}
	}
	for _, c := range r.Controls {
		_, ctl, ok := catalog.MustLoad().Control(c.ID)
		switch {
		case !ok:
			errs = append(errs, "unknown control "+c.ID)
		case ctl.Method != catalog.MethodAgent && ctl.Method != catalog.MethodManual:
			errs = append(errs, c.ID+" is verified by tools; a review cannot attest it")
		case !allowed[c.State]:
			errs = append(errs, c.ID+": state must be PASS, FAIL, WARNING or INCONCLUSIVE")
		case strings.TrimSpace(c.Summary) == "":
			errs = append(errs, c.ID+": summary is required")
		case (c.State == model.StateFail || c.State == model.StateWarning) && !withFinding[c.ID]:
			errs = append(errs, c.ID+": a FAIL or WARNING needs at least one finding for this control, so that the gate counts it")
		case c.State == model.StateFail && !failing[c.ID]:
			errs = append(errs, c.ID+": a FAIL needs a finding of severity low or higher, so that the gate counts it; use WARNING for info findings")
		}
	}
	for i, f := range r.Findings {
		where := fmt.Sprintf("findings[%d]", i)
		if _, _, ok := cat.Control(f.ControlID); !ok {
			errs = append(errs, where+": unknown control "+f.ControlID)
		}
		if _, ok := model.ParseSeverity(string(f.Severity)); !ok {
			errs = append(errs, where+": invalid severity")
		}
		if f.Confidence != model.ConfidenceHigh && f.Confidence != model.ConfidenceMedium && f.Confidence != model.ConfidenceLow {
			errs = append(errs, where+": confidence must be high, medium or low")
		}
		if strings.TrimSpace(f.Title) == "" {
			errs = append(errs, where+": title is required")
		}
		if f.Path != "" && (filepath.IsAbs(f.Path) || strings.HasPrefix(filepath.Clean(f.Path), "..")) {
			errs = append(errs, where+": path must be relative to the project root")
		}
	}
	for i, t := range r.Triage {
		where := fmt.Sprintf("triage[%d]", i)
		if !strings.HasPrefix(t.Finding, "RGF-") && len(t.Finding) < 12 {
			errs = append(errs, where+": finding must be a finding id (RGF-...) or a fingerprint")
		}
		if t.Status != model.StatusConfirmed && t.Status != model.StatusFalsePositive {
			errs = append(errs, where+": status must be confirmed or false_positive")
		}
		if strings.TrimSpace(t.Reason) == "" {
			errs = append(errs, where+": reason is required")
		}
	}
	if len(errs) > 0 {
		return errors.New("invalid review:\n  - " + strings.Join(errs, "\n  - "))
	}
	return nil
}

func RecordReview(root string, r Review, revision model.Revision) error {
	if err := r.Validate(); err != nil {
		return err
	}
	unlock, err := lockReviews(root)
	if err != nil {
		return err
	}
	defer unlock()
	all, err := LoadReviews(root)
	if err != nil {
		return err
	}
	r.Revision = revision.Key()
	r.RecordedAt = time.Now().UTC()
	r.Kind = reviewerKind(r.Reviewer)
	redactReview(&r)
	r.Seal = r.seal()
	all.Items = append(all.Items, r)
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(reviewsPath(root), data)
}

const reviewLockWait = 10 * time.Second

// lockReviews serializes record calls from several processes, which would otherwise drop each other's reviews.
func lockReviews(root string) (func(), error) {
	if err := os.MkdirAll(filepath.Join(root, StateDir), 0o700); err != nil {
		return nil, err
	}
	if err := checkStateDir(root); err != nil {
		return nil, err
	}
	path := filepath.Join(root, StateDir, "reviews.lock")
	deadline := time.Now().Add(reviewLockWait)
	for {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%s is held by another record; remove it if no record is running", path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// seal binds a review to this machine: a reviews.json shipped untracked in a checkout cannot attest controls in advance.
func (r Review) seal() string {
	r.Seal = ""
	data, _ := json.Marshal(r)
	return sealBytes(data)
}

// trusted keeps only the reviews sealed on this machine: reviews.json is repository content, so an unsealed review attests nothing, committed or not.
func (rs *Reviews) trusted(ctx context.Context, root string, rev model.Revision) int {
	ignored := 0
	kept := rs.Items[:0]
	for _, r := range rs.Items {
		if r.Seal != "" && hmac.Equal([]byte(r.Seal), []byte(r.seal())) {
			kept = append(kept, r)
		} else {
			ignored++
		}
	}
	rs.Items = kept
	rs.carryOver(ctx, root, rev)
	return ignored
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// carryOver keeps reviews of an earlier clean commit valid when nothing outside the state directory changed since, so committing reviews.json does not void them.
func (rs *Reviews) carryOver(ctx context.Context, root string, rev model.Revision) {
	if rev.Commit == "" || rev.Tree != "" {
		return
	}
	var g *gitx.Repo
	same := map[string]bool{}
	for i := range rs.Items {
		commit, tree, ok := strings.Cut(rs.Items[i].Revision, "@")
		if !ok || tree != "" || !commitPattern.MatchString(commit) || commit == rev.Commit {
			continue
		}
		if _, seen := same[commit]; !seen {
			if g == nil {
				if g, ok = gitx.Open(ctx, root); !ok {
					return
				}
			}
			_, ancestor := g.Run(ctx, "merge-base", "--is-ancestor", "--end-of-options", commit, rev.Commit)
			_, unchanged := g.Run(ctx, "diff-tree", "--quiet", "-r", "--end-of-options", commit, rev.Commit, "--", ":/", ":(exclude)"+StateDir)
			same[commit] = ancestor && unchanged
		}
		if same[commit] {
			rs.Items[i].Revision = rev.Key()
		}
	}
}

func reviewerKind(reviewer string) string {
	if strings.HasPrefix(reviewer, "human:") {
		return "manual"
	}
	return "agent"
}

// redactReview runs before writing because reviews.json is the one state file kept in git.
func redactReview(r *Review) {
	for i := range r.Controls {
		c := &r.Controls[i]
		c.Summary = redact.String(c.Summary)
		for j := range c.Evidence {
			c.Evidence[j] = redact.String(c.Evidence[j])
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Title, f.Description, f.Recommendation = redact.String(f.Title), redact.String(f.Description), redact.String(f.Recommendation)
	}
	for i := range r.Triage {
		r.Triage[i].Reason = redact.String(r.Triage[i].Reason)
	}
}

// apply re-validates stored reviews: reviews.json can be edited by hand, and
// only record enforces that reviews never attest tool or native controls.
func (rs *Reviews) apply(p *Plan, attest map[string]attestation) ([]model.Finding, error) {
	active := activeControls(p)
	var out []model.Finding
	seen := map[string]int{}
	for _, r := range rs.Items {
		if r.Revision != p.Revision.Key() {
			continue
		}
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("%s: review by %s: %w", reviewsPath(p.Root), r.Reviewer, err)
		}
		for _, c := range r.Controls {
			if active[c.ID] {
				attest[c.ID] = attestation{state: c.State, reviewer: r.Reviewer, summary: c.Summary}
			}
		}
		source := model.SourceAgent
		if reviewerKind(r.Reviewer) == "manual" {
			source = model.SourceManual
		}
		for _, f := range r.Findings {
			if !active[f.ControlID] {
				continue
			}
			audit, _, _ := catalog.MustLoad().Control(f.ControlID)
			fp := hash("review", f.ControlID, f.Path, f.Title)
			if i, ok := seen[fp]; ok {
				if f.Severity.Rank() > out[i].Severity.Rank() {
					out[i].Severity, out[i].Occurrences[0].Severity = f.Severity, f.Severity
				}
				continue
			}
			seen[fp] = len(out)
			path := filepath.ToSlash(filepath.Clean(f.Path))
			if f.Path == "" {
				path = ""
			}
			out = append(out, model.Finding{
				ID: "RGF-" + fp[:12], Fingerprint: fp, RuleID: "review." + f.ControlID, Title: redact.String(f.Title),
				Description: redact.String(f.Description), AuditID: audit.ID, ControlID: f.ControlID, Category: audit.Slug,
				Severity: f.Severity, Confidence: f.Confidence, Kind: model.KindReview, Source: source, Tool: r.Reviewer,
				Location: model.Location{Path: path, StartLine: f.Line}, References: f.References,
				Recommendation: redact.String(f.Recommendation), Status: model.StatusNeedsReview,
				ResolutionCriteria: "A follow-up review records the control as PASS for a new revision.",
				ProjectRevision:    p.Revision.String(),
				Occurrences:        []model.Occurrence{{Tool: r.Reviewer, RuleID: "review." + f.ControlID, Fingerprint: fp, Title: f.Title, Severity: f.Severity, Location: model.Location{Path: path, StartLine: f.Line}}},
			})
		}
	}
	return out, nil
}

// applyTriage lets a review settle heuristic signals only; findings confirmed
// by a scanner cannot be dismissed by an agent or a reviewer.
func (rs *Reviews) applyTriage(rev model.Revision, findings []model.Finding) int {
	applied := 0
	for _, r := range rs.Items {
		if r.Revision != rev.Key() {
			continue
		}
		for _, t := range r.Triage {
			for i := range findings {
				f := &findings[i]
				if f.Kind != model.KindHeuristic || !f.Status.IsOpen() {
					continue
				}
				if f.ID != t.Finding && !strings.HasPrefix(f.Fingerprint, t.Finding) {
					continue
				}
				f.Status = t.Status
				f.StatusReason = redact.String(t.Reason) + " (" + r.Reviewer + ")"
				if t.Status == model.StatusConfirmed {
					f.Kind = model.KindReview
				}
				applied++
			}
		}
	}
	return applied
}
