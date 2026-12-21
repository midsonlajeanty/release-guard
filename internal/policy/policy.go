package policy

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/config"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type Profile struct {
	Name             string                 `json:"name"`
	Description      string                 `json:"description"`
	Audits           []string               `json:"audits"`
	Mandatory        []string               `json:"mandatory"`
	BlockOpen        map[model.Severity]int `json:"block_open"`
	WarnOpen         map[model.Severity]int `json:"warn_open"`
	MinScore         float64                `json:"min_score"`
	MinCoverage      float64                `json:"min_coverage"`
	RequireReview    bool                   `json:"require_review"`
	MissingMandatory model.Decision         `json:"missing_mandatory"`
}

const all = "*"

var profiles = map[string]Profile{
	"quick": {
		Name: "quick", Description: "Fast pre-commit or pull request check: secrets, dependencies, stubs and documentation basics.",
		Audits: []string{"security", "dependencies", "ai-integrity", "documentation"}, Mandatory: []string{"security"},
		BlockOpen: map[model.Severity]int{model.SeverityCritical: 0}, WarnOpen: map[model.Severity]int{model.SeverityHigh: 0},
		MinScore: 0, MinCoverage: 0, MissingMandatory: model.DecisionInconclusive,
	},
	"standard": {
		Name: "standard", Description: "Default release check: every applicable automated audit; critical findings block.",
		Audits: []string{all}, Mandatory: []string{"security", "dependencies", "quality", "testing", "documentation"},
		BlockOpen: map[model.Severity]int{model.SeverityCritical: 0}, WarnOpen: map[model.Severity]int{model.SeverityHigh: 0, model.SeverityMedium: 10},
		MinScore: 60, MinCoverage: 0.3, MissingMandatory: model.DecisionInconclusive,
	},
	"comprehensive": {
		Name: "comprehensive", Description: "Standard plus required agent reviews in mandatory audits.",
		Audits: []string{all}, Mandatory: []string{"security", "dependencies", "quality", "ai-integrity", "testing", "auth", "api", "infrastructure", "documentation"},
		BlockOpen: map[model.Severity]int{model.SeverityCritical: 0, model.SeverityHigh: 0}, WarnOpen: map[model.Severity]int{model.SeverityMedium: 5},
		MinScore: 70, MinCoverage: 0.5, RequireReview: true, MissingMandatory: model.DecisionInconclusive,
	},
	"production": {
		Name: "production", Description: "Go/no-go for production: high findings block and missing mandatory evidence blocks.",
		Audits: []string{all}, Mandatory: []string{"security", "dependencies", "quality", "ai-integrity", "testing", "auth", "api", "infrastructure", "observability", "documentation"},
		BlockOpen: map[model.Severity]int{model.SeverityCritical: 0, model.SeverityHigh: 0}, WarnOpen: map[model.Severity]int{model.SeverityMedium: 0},
		MinScore: 75, MinCoverage: 0.6, RequireReview: true, MissingMandatory: model.DecisionBlocked,
	},
	"high-assurance": {
		Name: "high-assurance", Description: "Regulated or critical systems: medium findings block, near-complete coverage required.",
		Audits: []string{all}, Mandatory: []string{all},
		BlockOpen: map[model.Severity]int{model.SeverityCritical: 0, model.SeverityHigh: 0, model.SeverityMedium: 0}, WarnOpen: map[model.Severity]int{model.SeverityLow: 0},
		MinScore: 85, MinCoverage: 0.8, RequireReview: true, MissingMandatory: model.DecisionBlocked,
	},
}

var ErrUnknownProfile = errors.New("unknown profile")

func Names() []string {
	out := make([]string, 0, len(profiles)+1)
	for n := range profiles {
		out = append(out, n)
	}
	sort.Strings(out)
	return append(out, "custom")
}

func Get(name string) (Profile, bool) {
	if name == "" {
		name = "standard"
	}
	if name == "custom" {
		p := profiles["standard"]
		p.Name = "custom"
		p.Description = "Standard profile adjusted by releaseguard.yaml thresholds."
		return clone(p), true
	}
	p, ok := profiles[name]
	return clone(p), ok
}

func clone(p Profile) Profile {
	p.Audits = append([]string(nil), p.Audits...)
	p.Mandatory = append([]string(nil), p.Mandatory...)
	b, w := map[model.Severity]int{}, map[model.Severity]int{}
	for k, v := range p.BlockOpen {
		b[k] = v
	}
	for k, v := range p.WarnOpen {
		w[k] = v
	}
	p.BlockOpen, p.WarnOpen = b, w
	return p
}

type Effective struct {
	Profile
	Relaxations []string `json:"relaxations,omitempty"`
	leftOut     map[string]bool
}

func Resolve(name string, cfg *config.Config) (Effective, error) {
	if name == "" {
		name = cfg.Profile
	}
	p, ok := Get(name)
	if !ok {
		return Effective{}, fmt.Errorf("%w %q (valid: %s)", ErrUnknownProfile, name, strings.Join(Names(), ", "))
	}
	eff := Effective{Profile: p, leftOut: map[string]bool{}}
	for _, m := range cfg.Audits.Mandatory {
		if !slices.Contains(eff.Mandatory, m) && !slices.Contains(eff.Mandatory, all) {
			eff.Mandatory = append(eff.Mandatory, m)
		}
	}
	if len(cfg.Exclude) > 0 {
		eff.Relaxations = append(eff.Relaxations, "files left out of every check: "+strings.Join(cfg.Exclude, ", "))
	}
	for _, a := range catalog.MustLoad().Audits {
		if why := cfg.Audits.LeavesOut(a); why != "" && eff.IsMandatory(a.Slug) {
			eff.leftOut[a.Slug] = true
			eff.Relaxations = append(eff.Relaxations, "mandatory audit "+a.Slug+" "+why)
		}
	}
	for _, a := range catalog.MustLoad().Audits {
		if !eff.IsMandatory(a.Slug) || eff.leftOut[a.Slug] {
			continue
		}
		var off []string
		for _, c := range a.Controls {
			for _, t := range c.Tools {
				if cfg.ToolDisabled(t) && !slices.Contains(off, t) {
					off = append(off, t)
				}
			}
		}
		if len(off) > 0 {
			eff.Relaxations = append(eff.Relaxations, "tools disabled in mandatory audit "+a.Slug+": "+strings.Join(off, ", "))
		}
	}
	if r := cfg.Tools.Semgrep.RegistryRulesets; r != nil && !slices.Contains(r, "p/default") {
		replacement := strings.Join(r, ", ")
		if replacement == "" {
			replacement = "nothing"
		}
		eff.Relaxations = append(eff.Relaxations, "Semgrep default rules (p/default) replaced by "+replacement)
	}
	for sevName, limit := range cfg.Thresholds.MaxOpen {
		sev, _ := model.ParseSeverity(sevName)
		if cur, blocking := eff.BlockOpen[sev]; blocking && limit > cur {
			eff.Relaxations = append(eff.Relaxations, fmt.Sprintf("max_open.%s raised from %d to %d", sev, cur, limit))
		}
		eff.BlockOpen[sev] = limit
	}
	if s := cfg.Thresholds.MinScore; s != nil {
		if *s < eff.MinScore {
			eff.Relaxations = append(eff.Relaxations, fmt.Sprintf("min_score lowered from %.0f to %.0f", eff.MinScore, *s))
		}
		eff.MinScore = *s
	}
	if c := cfg.Thresholds.MinCoverage; c != nil {
		if *c < eff.MinCoverage {
			eff.Relaxations = append(eff.Relaxations, fmt.Sprintf("min_coverage lowered from %.2f to %.2f", eff.MinCoverage, *c))
		}
		eff.MinCoverage = *c
	}
	return eff, nil
}

func (p Profile) Includes(slug string) bool {
	return slices.Contains(p.Audits, all) || slices.Contains(p.Audits, slug)
}

func (p Profile) IsMandatory(slug string) bool {
	return slices.Contains(p.Mandatory, all) || slices.Contains(p.Mandatory, slug)
}

// Reevaluate judges a stored run under another policy; mandatory audits that the run left out count as missing.
func Reevaluate(run *model.AuditRun, eff Effective, now time.Time) {
	for i := range run.Audits {
		run.Audits[i].Mandatory = run.Audits[i].Selected && eff.IsMandatory(run.Audits[i].Slug)
	}
	run.Profile = eff.Name
	run.Gate = Evaluate(run, eff, now)
}

func neverRun(run *model.AuditRun, eff Effective) []string {
	if len(run.Selection) > 0 {
		return nil
	}
	var out []string
	for _, a := range run.Audits {
		if a.Selected || !eff.IsMandatory(a.Slug) || eff.leftOut[a.Slug] {
			continue
		}
		audit, _ := catalog.MustLoad().Audit(a.Slug)
		if applies, _ := catalog.Applies(audit.AppliesWhen, run.Project); applies {
			out = append(out, a.ID+" "+a.Slug)
		}
	}
	return out
}

func Evaluate(run *model.AuditRun, eff Effective, now time.Time) model.GateResult {
	g := model.GateResult{Decision: model.DecisionReady, Policy: eff.Name, EvaluatedAt: now}
	add := func(rule string, outcome model.Decision, msg string, ids []string) {
		g.Reasons = append(g.Reasons, model.GateReason{Rule: rule, Outcome: outcome, Message: msg, Findings: ids})
	}
	open := map[model.Severity][]string{}
	openHeuristic := 0
	accepted := 0
	for _, f := range run.Findings {
		switch {
		case f.Status == model.StatusAcceptedRisk:
			if f.Severity.Rank() >= model.SeverityHigh.Rank() {
				accepted++
			}
		case f.Status.IsOpen() && f.Kind == model.KindHeuristic:
			openHeuristic++
		case f.Status.IsOpen():
			open[f.Severity] = append(open[f.Severity], f.ID)
		}
	}
	for _, sev := range model.Severities {
		n := len(open[sev])
		if limit, ok := eff.BlockOpen[sev]; ok && n > limit {
			add("max_open."+string(sev), model.DecisionBlocked, fmt.Sprintf("%d open %s finding(s), policy allows %d", n, sev, limit), first(open[sev], 20))
		} else if limit, ok := eff.WarnOpen[sev]; ok && n > limit {
			add("warn_open."+string(sev), model.DecisionReadyConditions, fmt.Sprintf("%d open %s finding(s) must be accepted or fixed (target %d)", n, sev, limit), first(open[sev], 20))
		}
	}
	missing := neverRun(run, eff)
	var errored []string
	for _, a := range run.Audits {
		if !a.Mandatory {
			continue
		}
		for _, c := range a.Controls {
			if !c.State.Executed() && c.State != model.StateNotApplicable && requiredControl(c, eff) {
				if c.State == model.StateError {
					errored = append(errored, c.ID)
				} else {
					missing = append(missing, c.ID)
				}
			}
		}
		switch {
		case len(a.Controls) == 0:
		case a.State == model.StateError:
			errored = append(errored, a.ID)
		case a.State == model.StateNotExecuted, a.State == model.StateSkipped:
			missing = append(missing, a.ID)
		case a.State == model.StateInconclusive && !slices.ContainsFunc(a.Controls, decided):
			missing = append(missing, a.ID)
		}
	}
	var otherErrors []string
	for _, a := range run.Audits {
		if !a.Selected {
			continue
		}
		for _, c := range a.Controls {
			if c.State == model.StateError && !slices.Contains(errored, c.ID) {
				otherErrors = append(otherErrors, c.ID)
			}
		}
	}
	if len(otherErrors) > 0 {
		add("tool_errors", model.DecisionReadyConditions, fmt.Sprintf("%d control(s) could not run because a tool failed: %s; see the tool executions", len(otherErrors), strings.Join(first(otherErrors, 15), ", ")), nil)
	}
	if files := run.UnanalyzedFiles(); len(files) > 0 {
		names := make([]string, len(files))
		for i, f := range files {
			names[i] = f.Path + " (" + strings.Join(f.Tools, ", ") + ")"
		}
		add("unanalyzed_files", model.DecisionReadyConditions, fmt.Sprintf("%d file(s) could not be fully analyzed, so a clean result there proves nothing: %s", len(files), strings.Join(first(names, 10), ", ")), nil)
	}
	if len(errored) > 0 {
		add("mandatory_controls", eff.MissingMandatory, fmt.Sprintf("%d mandatory control(s) failed to execute: %s", len(errored), strings.Join(first(errored, 15), ", ")), nil)
	}
	if len(missing) > 0 {
		add("mandatory_controls", eff.MissingMandatory, fmt.Sprintf("%d mandatory control(s) not executed: %s", len(missing), strings.Join(first(missing, 15), ", ")), nil)
	}
	if run.Score.Coverage < eff.MinCoverage {
		add("min_coverage", model.DecisionInconclusive, fmt.Sprintf("control coverage %.0f%% is below the required %.0f%%", run.Score.Coverage*100, eff.MinCoverage*100), nil)
	}
	if run.Score.Overall != nil && *run.Score.Overall < eff.MinScore {
		add("min_score", model.DecisionReadyConditions, fmt.Sprintf("overall score %.0f is below the target %.0f", *run.Score.Overall, eff.MinScore), nil)
	}
	if run.Score.Overall == nil {
		add("score", model.DecisionInconclusive, "no audit produced a score", nil)
	}
	if openHeuristic > 0 {
		add("heuristics", model.DecisionReadyConditions, fmt.Sprintf("%d heuristic signal(s) need human review", openHeuristic), nil)
	}
	if accepted > 0 {
		add("accepted_risks", model.DecisionReadyConditions, fmt.Sprintf("%d high or critical finding(s) released under accepted risk", accepted), nil)
	}
	for _, r := range eff.Relaxations {
		add("policy_relaxation", model.DecisionReadyConditions, "repository configuration relaxed the profile: "+r, nil)
	}
	if run.Project.Truncated {
		add("partial_inventory", model.DecisionInconclusive, "discovery stopped after its file limit; some files of the project were never seen", nil)
	}
	if run.Partial {
		add("partial_run", model.DecisionInconclusive, "the run was interrupted; results are partial", nil)
	}
	if len(run.Selection) > 0 {
		var left, mandatory []string
		for _, au := range run.Audits {
			if au.Selected || au.State == model.StateNotApplicable {
				continue
			}
			if eff.IsMandatory(au.Slug) && !eff.leftOut[au.Slug] {
				mandatory = append(mandatory, au.Slug)
			} else {
				left = append(left, au.Slug)
			}
		}
		if len(mandatory) > 0 {
			add("partial_selection", eff.MissingMandatory, fmt.Sprintf("only the selected audits were evaluated; %d mandatory audit(s) not run: %s", len(mandatory), strings.Join(first(mandatory, 20), ", ")), nil)
		}
		if len(left) > 0 {
			add("partial_selection", model.DecisionReadyConditions, fmt.Sprintf("only the selected audits were evaluated; %d applicable audit(s) not run: %s", len(left), strings.Join(first(left, 20), ", ")), nil)
		}
	}
	for _, r := range g.Reasons {
		g.Decision = worse(g.Decision, r.Outcome)
		if r.Outcome == model.DecisionReadyConditions {
			g.Conditions = append(g.Conditions, r.Message)
		}
	}
	if len(g.Reasons) == 0 {
		add("all", model.DecisionReady, "every mandatory criterion of the policy is satisfied", nil)
	}
	g.Limits = limits(run, eff)
	return g
}

func requiredControl(c model.ControlResult, eff Effective) bool {
	switch c.Method {
	case "agent":
		return eff.RequireReview
	case "manual":
		return false
	}
	return c.Required
}

func worse(a, b model.Decision) model.Decision {
	rank := map[model.Decision]int{model.DecisionReady: 0, model.DecisionReadyConditions: 1, model.DecisionInconclusive: 2, model.DecisionBlocked: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func first(ids []string, n int) []string {
	if len(ids) > n {
		return ids[:n]
	}
	return ids
}

func limits(run *model.AuditRun, eff Effective) []string {
	tools := []string{}
	for _, e := range run.Executions {
		if e.Status == model.ExecOK {
			v := e.Tool
			if e.Version != "" {
				v += " " + e.Version
			}
			tools = append(tools, v)
		}
	}
	out := []string{
		"Applies only to revision " + run.Revision.String() + " evaluated on " + run.FinishedAt.UTC().Format(time.RFC3339) + ".",
		"Applies only to the audited scope (" + run.Root + ") and the " + eff.Name + " policy.",
		"Based only on the tools that ran: " + strings.Join(tools, ", ") + ".",
		"A READY decision is not a guarantee that the software is free of vulnerabilities or defects.",
	}
	if run.Project.Has(model.TraitPrivate) {
		out = append(out, "Audited as a private project (--private): open-source checks were left out (branch protection and code review on GitHub, project license, SECURITY.md).")
	}
	if run.IgnoredReviews > 0 {
		out = append(out, fmt.Sprintf("%d recorded review(s) in reviews.json were ignored: they were not recorded on this machine and reviews.json is not committed unchanged in git.", run.IgnoredReviews))
	}
	if len(run.Suppressions) > 0 {
		out = append(out, "Scanners honored suppression files committed in the repository: "+strings.Join(run.Suppressions, ", ")+". Review them as part of the release.")
	}
	return out
}

func decided(c model.ControlResult) bool {
	return c.State == model.StatePass || c.State == model.StateFail || c.State == model.StateWarning
}
