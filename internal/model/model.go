package model

import (
	"sort"
	"time"
)

const SchemaVersion = "1.0"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

var Severities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

func ParseSeverity(v string) (Severity, bool) {
	for _, s := range Severities {
		if string(s) == v {
			return s, true
		}
	}
	return "", false
}

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

type FindingKind string

const (
	KindDetected  FindingKind = "detected"
	KindHeuristic FindingKind = "heuristic"
	KindReview    FindingKind = "review"
)

type FindingStatus string

const (
	StatusOpen          FindingStatus = "open"
	StatusConfirmed     FindingStatus = "confirmed"
	StatusFalsePositive FindingStatus = "false_positive"
	StatusNeedsReview   FindingStatus = "needs_review"
	StatusInProgress    FindingStatus = "in_progress"
	StatusFixed         FindingStatus = "fixed"
	StatusVerified      FindingStatus = "verified"
	StatusAcceptedRisk  FindingStatus = "accepted_risk"
)

func (s FindingStatus) IsOpen() bool {
	switch s {
	case StatusOpen, StatusConfirmed, StatusNeedsReview, StatusInProgress:
		return true
	}
	return false
}

type State string

const (
	StatePass          State = "PASS"
	StateFail          State = "FAIL"
	StateWarning       State = "WARNING"
	StateSkipped       State = "SKIPPED"
	StateNotApplicable State = "NOT_APPLICABLE"
	StateNotExecuted   State = "NOT_EXECUTED"
	StateError         State = "ERROR"
	StateInconclusive  State = "INCONCLUSIVE"
)

func (s State) Executed() bool {
	switch s {
	case StatePass, StateFail, StateWarning:
		return true
	}
	return false
}

type Decision string

const (
	DecisionReady           Decision = "READY"
	DecisionReadyConditions Decision = "READY_WITH_CONDITIONS"
	DecisionBlocked         Decision = "BLOCKED"
	DecisionInconclusive    Decision = "INCONCLUSIVE"
)

type Source string

const (
	SourceTool   Source = "tool"
	SourceNative Source = "native"
	SourceAgent  Source = "agent"
	SourceManual Source = "manual"
)

type Location struct {
	Path      string `json:"path,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Column    int    `json:"column,omitempty"`
}

type Reference struct {
	Standard string `json:"standard"`
	ID       string `json:"id"`
	Version  string `json:"version,omitempty"`
}

type Occurrence struct {
	Tool        string   `json:"tool"`
	RuleID      string   `json:"rule_id"`
	Fingerprint string   `json:"fingerprint"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Location    Location `json:"location"`
	EvidenceID  string   `json:"evidence_id,omitempty"`
}

type Finding struct {
	ID                 string        `json:"id"`
	Fingerprint        string        `json:"fingerprint"`
	RuleID             string        `json:"rule_id"`
	Title              string        `json:"title"`
	Description        string        `json:"description,omitempty"`
	AuditID            string        `json:"audit_id"`
	ControlID          string        `json:"control_id,omitempty"`
	RelatedControls    []string      `json:"related_controls,omitempty"`
	Category           string        `json:"category"`
	Severity           Severity      `json:"severity"`
	Confidence         Confidence    `json:"confidence"`
	Kind               FindingKind   `json:"kind"`
	Source             Source        `json:"source"`
	Tool               string        `json:"tool"`
	Location           Location      `json:"location"`
	Snippet            string        `json:"snippet,omitempty"`
	EvidenceIDs        []string      `json:"evidence_ids,omitempty"`
	Impact             string        `json:"impact,omitempty"`
	References         []Reference   `json:"references,omitempty"`
	Recommendation     string        `json:"recommendation,omitempty"`
	ResolutionCriteria string        `json:"resolution_criteria,omitempty"`
	Status             FindingStatus `json:"status"`
	StatusReason       string        `json:"status_reason,omitempty"`
	Occurrences        []Occurrence  `json:"occurrences,omitempty"`
	ProjectRevision    string        `json:"project_revision,omitempty"`
	New                *bool         `json:"new,omitempty"`
}

type Evidence struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	AuditIDs    []string  `json:"audit_ids,omitempty"`
	Tool        string    `json:"tool,omitempty"`
	ToolVersion string    `json:"tool_version,omitempty"`
	Command     []string  `json:"command,omitempty"`
	ExitCode    int       `json:"exit_code"`
	Path        string    `json:"path"`
	SHA256      string    `json:"sha256"`
	Bytes       int       `json:"bytes"`
	Redacted    bool      `json:"redacted"`
	Revision    string    `json:"revision,omitempty"`
	ConfigHash  string    `json:"config_hash,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type ExecStatus string

const (
	ExecOK       ExecStatus = "ok"
	ExecFailed   ExecStatus = "failed"
	ExecTimeout  ExecStatus = "timeout"
	ExecMissing  ExecStatus = "missing"
	ExecSkipped  ExecStatus = "skipped"
	ExecCanceled ExecStatus = "canceled"
	ExecNoInput  ExecStatus = "no_input"
)

type ToolExecution struct {
	Tool       string     `json:"tool"`
	Version    string     `json:"version,omitempty"`
	Status     ExecStatus `json:"status"`
	Reason     string     `json:"reason,omitempty"`
	ExitCode   int        `json:"exit_code"`
	DurationMS int64      `json:"duration_ms"`
	Findings   int        `json:"findings"`
	EvidenceID string     `json:"evidence_id,omitempty"`
	AuditIDs   []string   `json:"audit_ids,omitempty"`
	Retried    bool       `json:"retried,omitempty"`

	Unanalyzed []FileIssue `json:"unanalyzed,omitempty"`
}

// FileIssue is a file a tool received but could not fully analyze: the absence of findings in it proves nothing.
type FileIssue struct {
	Path   string   `json:"path"`
	Line   int      `json:"line,omitempty"`
	Reason string   `json:"reason"`
	Tools  []string `json:"tools,omitempty"`
}

func (r *AuditRun) UnanalyzedFiles() []FileIssue {
	index := map[string]int{}
	var out []FileIssue
	for _, e := range r.Executions {
		for _, i := range e.Unanalyzed {
			n, ok := index[i.Path]
			if !ok {
				n = len(out)
				index[i.Path] = n
				out = append(out, FileIssue{Path: i.Path, Line: i.Line, Reason: i.Reason})
			}
			out[n].Tools = append(out[n].Tools, e.Tool)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out
}

type ControlResult struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Method   string   `json:"method"`
	Required bool     `json:"required,omitempty"`
	State    State    `json:"state"`
	Reason   string   `json:"reason,omitempty"`
	Tools    []string `json:"tools,omitempty"`
	Findings int      `json:"findings"`
	Attested string   `json:"attested_by,omitempty"`
}

type AuditResult struct {
	ID        string           `json:"id"`
	Slug      string           `json:"slug"`
	Name      string           `json:"name"`
	Domain    string           `json:"domain"`
	Mandatory bool             `json:"mandatory"`
	Selected  bool             `json:"selected"`
	State     State            `json:"state"`
	Reason    string           `json:"reason,omitempty"`
	Score     *float64         `json:"score,omitempty"`
	Controls  []ControlResult  `json:"controls"`
	Counts    map[Severity]int `json:"counts,omitempty"`
}

type DomainScore struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Weight   float64  `json:"weight"`
	Score    *float64 `json:"score"`
	Audits   []string `json:"audits"`
	Executed int      `json:"executed"`
}

type Score struct {
	Overall      *float64      `json:"overall"`
	Quality      *float64      `json:"quality"`
	Security     *float64      `json:"security"`
	Coverage     float64       `json:"coverage"`
	Confidence   Confidence    `json:"confidence"`
	ResidualRisk string        `json:"residual_risk"`
	Domains      []DomainScore `json:"domains"`
}

type GateReason struct {
	Rule     string   `json:"rule"`
	Outcome  Decision `json:"outcome"`
	Message  string   `json:"message"`
	Findings []string `json:"findings,omitempty"`
}

type GateResult struct {
	Decision    Decision     `json:"decision"`
	Policy      string       `json:"policy"`
	Reasons     []GateReason `json:"reasons"`
	Conditions  []string     `json:"conditions,omitempty"`
	Limits      []string     `json:"limits"`
	EvaluatedAt time.Time    `json:"evaluated_at"`
}

type Revision struct {
	VCS    string `json:"vcs,omitempty"`
	Commit string `json:"commit,omitempty"`
	Branch string `json:"branch,omitempty"`
	Dirty  bool   `json:"dirty"`
	Tag    string `json:"tag,omitempty"`
	Tree   string `json:"tree,omitempty"`
}

func (r Revision) Key() string { return r.Commit + "@" + r.Tree }

func (r Revision) String() string {
	if r.Commit == "" {
		return "unversioned"
	}
	s := r.Commit
	if len(s) > 12 {
		s = s[:12]
	}
	if r.Dirty {
		s += "+dirty"
	}
	return s
}

type RiskAcceptance struct {
	ID            string `json:"id" yaml:"id"`
	Fingerprint   string `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
	RuleID        string `json:"rule_id,omitempty" yaml:"rule_id,omitempty"`
	Path          string `json:"path,omitempty" yaml:"path,omitempty"`
	Justification string `json:"justification" yaml:"justification"`
	Owner         string `json:"owner" yaml:"owner"`
	Expires       string `json:"expires,omitempty" yaml:"expires,omitempty"`
}

type AuditRun struct {
	SchemaVersion  string           `json:"schema_version"`
	RunID          string           `json:"run_id"`
	GuardVersion   string           `json:"release_guard_version"`
	StartedAt      time.Time        `json:"started_at"`
	FinishedAt     time.Time        `json:"finished_at"`
	Root           string           `json:"root"`
	Revision       Revision         `json:"revision"`
	Profile        string           `json:"profile"`
	ConfigHash     string           `json:"config_hash"`
	Selection      []string         `json:"selection,omitempty"`
	Permissions    Permissions      `json:"permissions"`
	Project        ProjectProfile   `json:"project"`
	Audits         []AuditResult    `json:"audits"`
	Executions     []ToolExecution  `json:"executions"`
	Findings       []Finding        `json:"findings"`
	Evidence       []Evidence       `json:"evidence"`
	AcceptedRisks  []RiskAcceptance `json:"accepted_risks,omitempty"`
	Score          Score            `json:"score"`
	Gate           GateResult       `json:"gate"`
	Partial        bool             `json:"partial"`
	Suppressions   []string         `json:"suppressions,omitempty"`
	BaselineRunID  string           `json:"baseline_run_id,omitempty"`
	IgnoredReviews int              `json:"ignored_reviews,omitempty"`
}

type Permissions struct {
	Network       string   `json:"network"`
	ExecProject   bool     `json:"exec_project"`
	MutationTests bool     `json:"mutation_tests,omitempty"`
	ActiveTesting bool     `json:"active_testing"`
	ActiveTargets []string `json:"active_targets,omitempty"`
	FuzzAPI       bool     `json:"fuzz_api,omitempty"`
	Browser       bool     `json:"browser,omitempty"`
	Crawl         bool     `json:"crawl,omitempty"`
	LoadTest      bool     `json:"load_test,omitempty"`
	AuthHeaderEnv string   `json:"auth_header_env,omitempty"`
}

const (
	NetworkOff      = "off"
	NetworkMetadata = "metadata"
)
