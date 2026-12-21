package engine

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/redact"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
)

func activeControls(p *Plan) map[string]bool {
	active := map[string]bool{}
	for _, a := range p.Audits {
		if !a.Selected || !a.Applicable {
			continue
		}
		for _, c := range a.Controls {
			if c.State != model.StateNotApplicable {
				active[c.Control.ID] = true
			}
		}
	}
	return active
}

var lowersInTests = map[string]bool{"semgrep": true, "golangci-lint": true, "bandit": true, "ruff": true, "biome": true, "lizard": true, "mago": true, "phpstan": true, "psalm": true, "knip": true, "mypy": true, "mypy-project": true, "tsc": true, "rubocop": true, "dart": true, "cppcheck": true, "dotnet": true, "swiftlint": true, "pmd": true, "eslint": true, "spotbugs": true, "import-linter": true, "deptrac": true, "clippy": true, "yamllint": true, "markdownlint": true, "lychee": true}

func normalize(p *Plan, results []toolResult) []model.Finding {
	active := activeControls(p)
	lines := newLineCache(p.Root)
	seen := map[string]int{}
	testFiles := map[string]bool{}
	for _, f := range p.Project.FilesOf("test") {
		testFiles[f] = true
	}
	var out []model.Finding
	for _, r := range results {
		for _, raw := range r.out.Findings {
			if raw.Path != "" && !strings.Contains(raw.Path, "://") {
				raw.Path = filepath.ToSlash(raw.Path)
				if discovery.Excluded(raw.Path, p.Config.Exclude) || discovery.InIgnoredDir(raw.Path) {
					continue
				}
			}
			control, related := route(raw, active)
			if control == "" {
				continue
			}
			f := toFinding(p, r, raw, control, related, lines)
			if testFiles[f.Location.Path] && lowersInTests[r.tool.ID] && f.Severity.Rank() > model.SeverityLow.Rank() {
				f.Description = strings.TrimSpace(f.Description + " Severity lowered from " + string(f.Severity) + " to low: the code is a test and does not ship.")
				f.Severity = model.SeverityLow
				f.Occurrences[0].Severity = model.SeverityLow
			}
			seen[f.Fingerprint]++
			if n := seen[f.Fingerprint]; n > 1 {
				f.Fingerprint = hash(f.Fingerprint, strconv.Itoa(n))
				f.ID = "RGF-" + f.Fingerprint[:12]
				f.Occurrences[0].Fingerprint = f.Fingerprint
			}
			out = append(out, f)
		}
	}
	return out
}

func route(raw tools.RawFinding, active map[string]bool) (string, []string) {
	candidates := append([]string{raw.ControlID}, raw.Related...)
	for i, c := range candidates {
		if active[c] {
			var rel []string
			for j, r := range candidates {
				if j != i && active[r] {
					rel = append(rel, r)
				}
			}
			return c, rel
		}
	}
	return "", nil
}

func toFinding(p *Plan, r toolResult, raw tools.RawFinding, control string, related []string, lines *lineCache) model.Finding {
	cat := catalog.MustLoad()
	audit, _, _ := cat.Control(control)
	line := ""
	if raw.Path != "" && raw.Line > 0 && !strings.Contains(raw.Path, "://") {
		line = lines.get(raw.Path, raw.Line)
	}
	fpInput := raw.Fingerprint
	if fpInput == "" {
		fpInput = raw.RuleID + "|" + raw.Path + "|" + normalizeCode(line)
		if line == "" {
			fpInput += "|" + raw.Title
		}
	}
	fp := hash(fpInput)
	title := redact.String(raw.Title)
	kind := raw.Kind
	if kind == "" {
		kind = model.KindDetected
	}
	source := model.SourceTool
	if r.tool.Definition.Kind == "native" {
		source = model.SourceNative
	}
	refs := raw.References
	for _, s := range audit.Standards {
		if s.Standard != "CWE" {
			refs = append(refs, s)
		}
	}
	status := model.StatusOpen
	if kind == model.KindHeuristic {
		status = model.StatusNeedsReview
	}
	snippet := ""
	if line != "" && !strings.HasPrefix(raw.RuleID, "gitleaks.") {
		snippet = truncate(redact.String(strings.TrimSpace(line)), 240)
	}
	evidence := []string{}
	if r.exec.EvidenceID != "" {
		evidence = append(evidence, r.exec.EvidenceID)
	}
	f := model.Finding{
		ID: "RGF-" + fp[:12], Fingerprint: fp, RuleID: raw.RuleID, Title: title, Description: redact.String(raw.Description),
		AuditID: audit.ID, ControlID: control, Category: audit.Slug, Severity: raw.Severity, Confidence: raw.Confidence,
		Kind: kind, Source: source, Tool: r.tool.ID,
		Location: model.Location{Path: raw.Path, StartLine: raw.Line, EndLine: raw.EndLine, Column: raw.Column},
		Snippet:  snippet, EvidenceIDs: evidence, References: dedupeRefs(refs), Recommendation: raw.Recommendation,
		Impact:             impactFor(audit, raw.Severity),
		ResolutionCriteria: "The finding no longer appears when " + r.tool.ID + " re-runs on a new revision (releaseguard verify), or a reviewer records it as a false positive.",
		Status:             status, ProjectRevision: p.Revision.String(),
		Occurrences: []model.Occurrence{{Tool: r.tool.ID, RuleID: raw.RuleID, Fingerprint: fp, Title: title, Severity: raw.Severity,
			Location: model.Location{Path: raw.Path, StartLine: raw.Line}, EvidenceID: r.exec.EvidenceID}},
	}
	if f.Recommendation == "" {
		f.Recommendation = audit.Remediation
	}
	f.RelatedControls = related
	return f
}

func impactFor(a catalog.Audit, s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "May allow compromise or a production failure in scope of " + a.Name + "."
	case model.SeverityMedium:
		return "Weakens " + strings.ToLower(a.Name) + " and may combine with other issues."
	default:
		return "Limited direct impact; affects maintainability or defense in depth."
	}
}

func dedupeRefs(refs []model.Reference) []model.Reference {
	seen := map[string]bool{}
	var out []model.Reference
	for _, r := range refs {
		k := r.Standard + "|" + r.ID + "|" + r.Version
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

var spaces = regexp.MustCompile(`\s+`)

func normalizeCode(s string) string { return spaces.ReplaceAllString(strings.TrimSpace(s), " ") }

func hash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

type lineCache struct {
	root  string
	files map[string][]string
	bytes int64
}

func newLineCache(root string) *lineCache {
	return &lineCache{root: root, files: map[string][]string{}}
}

// maxCachedFile keeps snippets of very large files out of memory; findings there get no snippet.
const maxCachedFile = 4 << 20

// maxCachedBytes bounds the cache on monorepos with findings in thousands of files; past it the cache starts over.
const maxCachedBytes = 256 << 20

func (c *lineCache) get(rel string, n int) string {
	lines, ok := c.files[rel]
	if !ok {
		path := filepath.Join(c.root, filepath.FromSlash(rel))
		var f *os.File
		info, err := os.Stat(path)
		if err == nil && info.Size() <= maxCachedFile {
			f, err = os.Open(path)
		} else if err == nil {
			err = errors.New("too large")
		}
		if err == nil {
			if c.bytes+info.Size() > maxCachedBytes {
				c.files, c.bytes = map[string][]string{}, 0
			}
			c.bytes += info.Size()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 1<<20)
			for sc.Scan() {
				lines = append(lines, sc.Text())
			}
			_ = f.Close()
		}
		c.files[rel] = lines
	}
	if n < 1 || n > len(lines) {
		return ""
	}
	return lines[n-1]
}

var topics = map[string]struct {
	topic     string
	fileLevel bool
}{
	"psalm.UndefinedFunction":                       {"php-unknown-function", false},
	"phpstan.function.notFound":                     {"php-unknown-function", false},
	"psalm.UndefinedMethod":                         {"php-unknown-method", false},
	"phpstan.method.notFound":                       {"php-unknown-method", false},
	"psalm.UndefinedClass":                          {"php-unknown-class", false},
	"phpstan.class.notFound":                        {"php-unknown-class", false},
	"rg.config.docker-root":                         {"docker-root", true},
	"dockerfile.security.missing-user.missing-user": {"docker-root", true},
	"dockerfile.security.missing-user-entrypoint.missing-user-entrypoint": {"docker-root", true},
	"trivy.DS-0002":                  {"docker-root", true},
	"hadolint.DL3002":                {"docker-root", true},
	"rg.config.docker-unpinned-base": {"docker-unpinned", false},
	"hadolint.DL3007":                {"docker-unpinned", false},
	"hadolint.DL3006":                {"docker-unpinned", false},
	"trivy.DS-0001":                  {"docker-unpinned", false},
	"rg.config.pipe-to-shell":        {"pipe-to-shell", false},
	"hadolint.DL4006":                {"pipe-to-shell", false},
	"zizmor.unpinned-uses":           {"gha-unpinned", false},
	"yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag": {"gha-unpinned", false},
	"zizmor.template-injection":  {"gha-injection", false},
	"actionlint.untrusted-input": {"gha-injection", false},
	"yaml.github-actions.security.run-shell-injection.run-shell-injection": {"gha-injection", false},
	"zizmor.dangerous-triggers": {"gha-pr-target", true},
	"yaml.github-actions.security.pull-request-target-code-checkout.pull-request-target-code-checkout": {"gha-pr-target", true},
	"rg.integrity.swallowed-exception": {"swallowed-exception", false},
	"ruff.S110":                        {"swallowed-exception", false},
	"ruff.BLE001":                      {"swallowed-exception", false},
	"bandit.B110":                      {"swallowed-exception", false},
	"rg.tests.none":                    {"no-tests", true},
	"rg.probe.missing-csp":             {"http-csp", true}, "zap.10038-1": {"http-csp", true},
	"rg.probe.missing-hsts": {"http-hsts", true}, "zap.10035-1": {"http-hsts", true},
	"rg.probe.missing-nosniff": {"http-nosniff", true}, "zap.10021": {"http-nosniff", true},
	"rg.probe.clickjacking": {"http-framing", true}, "zap.10020-1": {"http-framing", true},
	"mago.no-empty-catch-clause": {"swallowed-exception", false},
	"trivy.KSV-0001":             {"k8s-escalation", true}, "kube-linter.privilege-escalation-container": {"k8s-escalation", true},
	"trivy.KSV-0012": {"k8s-root", true}, "kube-linter.run-as-non-root": {"k8s-root", true},
	"trivy.KSV-0013": {"k8s-latest", true}, "kube-linter.latest-tag": {"k8s-latest", true},
	"trivy.KSV-0014": {"k8s-rofs", true}, "kube-linter.no-read-only-root-fs": {"k8s-rofs", true},
	"trivy.KSV-0017": {"k8s-privileged", true}, "kube-linter.privileged-container": {"k8s-privileged", true},
	"trivy.KSV-0011": {"k8s-cpu", true}, "trivy.KSV-0015": {"k8s-cpu", true}, "kube-linter.unset-cpu-requirements": {"k8s-cpu", true},
	"trivy.KSV-0016": {"k8s-memory", true}, "trivy.KSV-0018": {"k8s-memory", true}, "kube-linter.unset-memory-requirements": {"k8s-memory", true},
}

var mergeClass = map[string]string{
	"RG-05.C2": "sast", "RG-05.C3": "sast", "RG-06.C1": "sast", "RG-07.C2": "sast", "RG-11.C1": "sast",
	"RG-16.C1": "config", "RG-16.C2": "config", "RG-16.C3": "config", "RG-16.C4": "config", "RG-16.C5": "config", "RG-04.C4": "config",
	"RG-02.C15": "types", "RG-02.C22": "types", "RG-02.C23": "types",
}

func topicOf(f model.Finding) (string, bool) {
	t, ok := topics[f.RuleID]
	return t.topic, ok && t.fileLevel
}

func sharesCWE(a, b model.Finding) bool {
	for _, x := range a.References {
		if x.Standard != "CWE" {
			continue
		}
		for _, y := range b.References {
			if y.Standard == "CWE" && x.ID == y.ID {
				return true
			}
		}
	}
	return false
}

func mergeable(a, b model.Finding) bool {
	if a.Location.Path == "" || a.Location.Path != b.Location.Path {
		return false
	}
	ta, fileA := topicOf(a)
	tb, _ := topicOf(b)
	if ta != "" && ta == tb {
		return fileA || a.Location.StartLine == b.Location.StartLine
	}
	if a.Location.StartLine == 0 || a.Location.StartLine != b.Location.StartLine {
		return false
	}
	if sharesCWE(a, b) {
		return true
	}
	ca, cb := mergeClass[a.ControlID], mergeClass[b.ControlID]
	return a.Tool != b.Tool && ca != "" && ca == cb && a.Kind == b.Kind
}

func dedupe(in []model.Finding) []model.Finding {
	parent := make([]int, len(in))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	// mergeable needs the same path and either the same topic or the same line, so only those buckets are compared.
	buckets := map[string][]int{}
	for i, f := range in {
		if f.Location.Path == "" {
			continue
		}
		line := f.Location.Path + "\x00" + strconv.Itoa(f.Location.StartLine)
		buckets[line] = append(buckets[line], i)
		if topic, _ := topicOf(f); topic != "" {
			buckets[f.Location.Path+"\x00topic\x00"+topic] = append(buckets[f.Location.Path+"\x00topic\x00"+topic], i)
		}
	}
	for _, idx := range buckets {
		for x := 0; x < len(idx); x++ {
			for y := x + 1; y < len(idx); y++ {
				if mergeable(in[idx[x]], in[idx[y]]) {
					parent[find(idx[y])] = find(idx[x])
				}
			}
		}
	}
	groups := map[int][]int{}
	var order []int
	for i := range in {
		r := find(i)
		if _, ok := groups[r]; !ok {
			order = append(order, r)
		}
		groups[r] = append(groups[r], i)
	}
	out := make([]model.Finding, 0, len(order))
	for _, r := range order {
		members := groups[r]
		sort.SliceStable(members, func(i, j int) bool { return better(in[members[i]], in[members[j]]) })
		lead := in[members[0]]
		if len(members) == 1 {
			out = append(out, lead)
			continue
		}
		fps := []string{}
		for _, m := range members {
			fps = append(fps, in[m].Fingerprint)
		}
		sort.Strings(fps)
		merged := lead
		merged.Fingerprint = hash(fps...)
		merged.ID = "RGF-" + merged.Fingerprint[:12]
		merged.Occurrences = nil
		tools := map[string]bool{}
		for _, m := range members {
			f := in[m]
			merged.Occurrences = append(merged.Occurrences, f.Occurrences...)
			merged.EvidenceIDs = appendUnique(merged.EvidenceIDs, f.EvidenceIDs...)
			merged.References = dedupeRefs(append(merged.References, f.References...))
			tools[f.Tool] = true
			if f.Kind == model.KindDetected && merged.Kind == model.KindHeuristic {
				merged.Kind, merged.Status = model.KindDetected, model.StatusOpen
			}
			merged.RelatedControls = appendUnique(merged.RelatedControls, f.RelatedControls...)
			if f.ControlID != merged.ControlID {
				merged.RelatedControls = appendUnique(merged.RelatedControls, f.ControlID)
			}
		}
		if len(tools) > 1 && merged.Confidence != model.ConfidenceHigh {
			merged.Confidence = model.ConfidenceHigh
		}
		out = append(out, merged)
	}
	return out
}

func better(a, b model.Finding) bool {
	if a.Severity.Rank() != b.Severity.Rank() {
		return a.Severity.Rank() > b.Severity.Rank()
	}
	ra, rb := confRank(a.Confidence), confRank(b.Confidence)
	if ra != rb {
		return ra > rb
	}
	return strings.HasPrefix(a.RuleID, "rg.") && !strings.HasPrefix(b.RuleID, "rg.")
}

func confRank(c model.Confidence) int {
	return map[model.Confidence]int{model.ConfidenceHigh: 3, model.ConfidenceMedium: 2, model.ConfidenceLow: 1}[c]
}

func appendUnique(list []string, values ...string) []string {
	for _, v := range values {
		found := false
		for _, x := range list {
			if x == v {
				found = true
				break
			}
		}
		if !found {
			list = append(list, v)
		}
	}
	return list
}

// applyExceptions accepts a merged finding only when every rule behind it is accepted.
func applyExceptions(findings []model.Finding, exceptions []model.RiskAcceptance, now time.Time) []model.RiskAcceptance {
	used := make([]bool, len(exceptions))
	for i := range findings {
		f := &findings[i]
		if !f.Status.IsOpen() {
			continue
		}
		remaining := map[string]bool{f.RuleID: true}
		for _, o := range f.Occurrences {
			remaining[o.RuleID] = true
		}
		rules := maps.Clone(remaining)
		var matched []int
		for n, e := range exceptions {
			if expired(e, now) || (e.Path != "" && !discovery.Match(e.Path, f.Location.Path)) || (e.RuleID != "" && !rules[e.RuleID]) {
				continue
			}
			if e.Fingerprint != "" {
				if !strings.HasPrefix(f.Fingerprint, e.Fingerprint) && f.ID != e.Fingerprint {
					continue
				}
				clear(remaining)
			}
			delete(remaining, e.RuleID)
			matched = append(matched, n)
		}
		if len(remaining) > 0 {
			continue
		}
		var reasons []string
		for _, n := range matched {
			e := exceptions[n]
			used[n] = true
			reasons = append(reasons, e.ID+": "+e.Justification+" (owner "+e.Owner+")")
		}
		f.Status, f.StatusReason = model.StatusAcceptedRisk, strings.Join(reasons, "; ")
	}
	var applied []model.RiskAcceptance
	for n, e := range exceptions {
		if used[n] {
			applied = append(applied, e)
		}
	}
	return applied
}

func expired(e model.RiskAcceptance, now time.Time) bool {
	exp, err := time.Parse("2006-01-02", e.Expires)
	return err == nil && now.After(exp.Add(24*time.Hour))
}

func markNew(findings []model.Finding, base *model.AuditRun) {
	known := map[string]bool{}
	for _, f := range base.Findings {
		known[f.Fingerprint] = true
		for _, o := range f.Occurrences {
			known[o.Fingerprint] = true
		}
	}
	for i := range findings {
		isNew := !known[findings[i].Fingerprint]
		if isNew {
			for _, o := range findings[i].Occurrences {
				if known[o.Fingerprint] {
					isNew = false
					break
				}
			}
		}
		findings[i].New = &isNew
	}
}
