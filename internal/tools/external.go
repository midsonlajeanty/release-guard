package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

func External() []Adapter {
	return []Adapter{
		semgrepAdapter{}, gitleaksAdapter{}, osvAdapter{}, trivyAdapter{}, zizmorAdapter{},
		actionlintAdapter{}, hadolintAdapter{}, shellcheckAdapter{}, ruffAdapter{}, banditAdapter{},
		golangciAdapter{}, biomeAdapter{}, govulncheckAdapter{}, lizardAdapter{}, licenseAdapter{},
		squawkAdapter{}, magoAdapter{}, vacuumAdapter{}, kubeLinterAdapter{}, jscpdAdapter{},
		vultureAdapter{}, phpstanAdapter{}, clippyAdapter{}, cargoDenyAdapter{},
		yamllintAdapter{}, markdownlintAdapter{}, lycheeAdapter{}, knipAdapter{},
		mypyAdapter{}, pmdAdapter{}, eslintAdapter{}, spotbugsAdapter{}, oasdiffAdapter{}, importLinterAdapter{}, deptracAdapter{}, valeAdapter{}, cargoMutantsAdapter{}, strykerAdapter{}, psalmAdapter{}, phpcsAdapter{}, cosignAdapter{}, playwrightAdapter{}, pitestAdapter{}, djangoAdapter{}, mutmutAdapter{}, scorecardAdapter{}, mypyProjectAdapter{}, tscAdapter{}, imageAdapter{}, rubocopAdapter{}, dartAdapter{}, cppcheckAdapter{}, dotnetAdapter{}, swiftlintAdapter{}, laravelAdapter{}, resolveAdapter{},
	}
}

var allPlatforms = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64"}

func severityFromWord(w string) model.Severity {
	switch strings.ToLower(w) {
	case "critical":
		return model.SeverityCritical
	case "error", "high":
		return model.SeverityHigh
	case "warning", "medium", "moderate":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	default:
		return model.SeverityInfo
	}
}

func confidenceFromWord(w string) model.Confidence {
	switch strings.ToLower(w) {
	case "high", "certain":
		return model.ConfidenceHigh
	case "low":
		return model.ConfidenceLow
	default:
		return model.ConfidenceMedium
	}
}

var cweID = regexp.MustCompile(`CWE-\d+`)

func normalizeCWEs(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		if id := cweID.FindString(v); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func cweRefs(cwes []string) []model.Reference {
	refs := make([]model.Reference, 0, len(cwes))
	for _, c := range cwes {
		refs = append(refs, model.Reference{Standard: "CWE", ID: c})
	}
	return refs
}

var (
	authCWEs = map[string]bool{"CWE-287": true, "CWE-306": true, "CWE-347": true, "CWE-384": true, "CWE-521": true, "CWE-522": true, "CWE-613": true, "CWE-916": true, "CWE-862": true, "CWE-863": true, "CWE-639": true, "CWE-352": true}
	sqlCWEs  = map[string]bool{"CWE-89": true, "CWE-564": true, "CWE-943": true}
	apiCWEs  = map[string]bool{"CWE-942": true, "CWE-346": true, "CWE-918": true}
)

func relatedControls(cwes []string) []string {
	var out []string
	for _, c := range cwes {
		switch {
		case authCWEs[c]:
			out = append(out, "RG-06.C1")
		case sqlCWEs[c]:
			out = append(out, "RG-11.C1")
		case apiCWEs[c]:
			out = append(out, "RG-07.C2")
		case c == "CWE-400":
			out = append(out, "RG-17.C1")
		}
	}
	return out
}

// fileLines reads each file once, as a parser can look up hundreds of packages in one lockfile.
type fileLines map[string][]string

func (c fileLines) lineOf(root, rel, needle string) int {
	lines, ok := c[rel]
	if !ok {
		lines = lowerLines(filepath.Join(root, filepath.FromSlash(rel)))
		c[rel] = lines
	}
	lower := strings.ToLower(needle)
	for i, l := range lines {
		if strings.Contains(l, lower) {
			return i + 1
		}
	}
	return 0
}

func lowerLines(path string) []string {
	f, err := os.Open(path) //nolint:gosec // a manifest of the audited project
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var lines []string
	for sc.Scan() {
		lines = append(lines, strings.ToLower(sc.Text()))
	}
	return lines
}

func groupFiles(p model.ProjectProfile, group string) []string {
	return p.FilesOf(group)
}

func has(p model.ProjectProfile, group, reason string) (bool, string) {
	if len(p.FilesOf(group)) == 0 {
		return false, reason
	}
	return true, ""
}

func abs(root string, rels []string) []string {
	out := make([]string, len(rels))
	for i, r := range rels {
		out[i] = filepath.Join(root, filepath.FromSlash(r))
	}
	return out
}

type semgrepAdapter struct{}

func (semgrepAdapter) Definition() Definition {
	return Definition{
		ID: "semgrep", Name: "Semgrep Community Edition", Kind: "external", Binary: "semgrep",
		Homepage: "https://semgrep.dev", License: "LGPL-2.1 (engine); registry rules under the Semgrep Rules License",
		Capabilities: []string{"sast", "code-smells", "iac"}, Platforms: []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"},
		Install: []string{"pipx install semgrep", "brew install semgrep", "uv tool install semgrep"},
		Network: "rule download from the Semgrep registry when network=metadata; bundled ReleaseGuard rules offline. Metrics disabled.",
		Risk:    RiskPassive, Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "parse partial results; control marked ERROR when no output", VersionArgs: []string{"--version"},
		Notes: "ReleaseGuard ships its own Apache-2.0 rules; registry rules are fetched, never redistributed.",
	}
}

func (semgrepAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if p.SourceFiles+len(p.FilesOf("dockerfile"))+len(p.FilesOf("github-workflow"))+len(p.FilesOf("terraform")) == 0 {
		return false, "no source, Dockerfile, workflow or Terraform files"
	}
	return true, ""
}

func (semgrepAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	rulesDir, err := writeBundledRules(rc.TempDir)
	if err != nil {
		return Output{}, err
	}
	args := []string{"scan", "--json", "--metrics=off", "--disable-version-check", "--quiet", "--no-git-ignore", "--project-root", rc.Root, "--config", rulesDir}
	if !rc.Offline() {
		rulesets := rc.Options.SemgrepRulesets
		if rulesets == nil {
			rulesets = []string{"p/default"}
		}
		for _, r := range rulesets {
			args = append(args, "--config", r)
		}
	}
	for _, d := range sortedIgnored() {
		args = append(args, "--exclude", d)
	}
	for _, e := range rc.Exclude {
		args = append(args, "--exclude", e)
	}
	args = append(args, rc.Root)
	out, err := run(ctx, rc, rc.Root, map[string]string{"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc struct {
		Results []struct {
			CheckID string                  `json:"check_id"`
			Path    string                  `json:"path"`
			Start   struct{ Line, Col int } `json:"start"`
			End     struct{ Line int }      `json:"end"`
			Extra   struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Metadata struct {
					Category   string          `json:"category"`
					CWE        json.RawMessage `json:"cwe"`
					Confidence string          `json:"confidence"`
					Control    string          `json:"rg_control"`
					Related    []string        `json:"rg_related"`
					References []string        `json:"references"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
		Errors []struct {
			Level string          `json:"level"`
			Type  json.RawMessage `json:"type"`
			Path  string          `json:"path"`
			Spans []struct {
				Start struct{ Line int } `json:"start"`
			} `json:"spans"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable semgrep output: "+err.Error())
	}
	for _, e := range doc.Errors {
		reason := semgrepErrorType(e.Type)
		if e.Path == "" {
			if e.Level == "error" {
				return failed(out, "semgrep reported an error: "+reason)
			}
			continue
		}
		rel := Rel(rc.Root, e.Path)
		if helmTemplate(rc.Root, rel) {
			continue
		}
		line := 0
		if len(e.Spans) > 0 {
			line = e.Spans[0].Start.Line
		}
		out.unanalyzed(rel, line, reason)
	}
	for _, r := range doc.Results {
		cwes := normalizeCWEs(stringList(r.Extra.Metadata.CWE))
		rel := Rel(rc.Root, r.Path)
		f := RawFinding{
			RuleID:      normalizeSemgrepID(r.CheckID),
			Title:       firstSentence(r.Extra.Message),
			Description: r.Extra.Message,
			Severity:    severityFromWord(r.Extra.Severity),
			Confidence:  confidenceFromWord(r.Extra.Metadata.Confidence),
			Kind:        model.KindDetected,
			Path:        rel, Line: r.Start.Line, EndLine: r.End.Line, Column: r.Start.Col,
			CWE: cwes, References: cweRefs(cwes),
		}
		switch {
		case r.Extra.Metadata.Control != "":
			f.ControlID, f.Related = r.Extra.Metadata.Control, r.Extra.Metadata.Related
		case strings.HasPrefix(rel, ".github/") || strings.Contains(rel, "/.github/"):
			f.ControlID, f.Related = "RG-16.C3", []string{"RG-04.C4"}
		case strings.Contains(strings.ToLower(path.Base(rel)), "dockerfile"):
			f.ControlID = "RG-16.C5"
		case r.Extra.Metadata.Category == "security":
			f.ControlID, f.Related = "RG-05.C2", relatedControls(cwes)
		case r.Extra.Metadata.Category == "reliability":
			f.ControlID = "RG-17.C1"
		default:
			f.ControlID = "RG-02.C4"
			if f.Severity.Rank() > model.SeverityMedium.Rank() {
				f.Severity = model.SeverityMedium
			}
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}

func semgrepErrorType(raw json.RawMessage) string {
	var name string
	if json.Unmarshal(raw, &name) == nil && name != "" {
		return strings.ToLower(name)
	}
	var tagged []json.RawMessage
	if json.Unmarshal(raw, &tagged) == nil && len(tagged) > 0 && json.Unmarshal(tagged[0], &name) == nil {
		if name == "PartialParsing" {
			return "syntax error, partially analyzed"
		}
		return strings.ToLower(name)
	}
	return "analysis error"
}

// helmTemplate skips chart templates: they are not valid YAML before rendering, and Trivy renders them.
func helmTemplate(root, rel string) bool {
	i := strings.LastIndex("/"+rel, "/templates/")
	if i < 0 {
		return false
	}
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(("/" + rel)[:i]), "Chart.yaml"))
	return err == nil
}

func stringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	return nil
}

func normalizeSemgrepID(id string) string {
	if i := strings.Index(id, "rg."); i >= 0 && (i == 0 || id[i-1] == '.') {
		return id[i:]
	}
	return id
}

func firstSentence(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if i := strings.Index(s, ". "); i > 0 && i < 160 {
		return s[:i]
	}
	if len(s) > 160 {
		return s[:157] + "..."
	}
	return strings.TrimSuffix(s, ".")
}

type gitleaksAdapter struct{}

func (gitleaksAdapter) Definition() Definition {
	return Definition{
		ID: "gitleaks", Name: "Gitleaks", Kind: "external", Binary: "gitleaks", Homepage: "https://github.com/gitleaks/gitleaks",
		License: "MIT", Capabilities: []string{"secrets"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install gitleaks", "brew install gitleaks"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Runs with --redact: secret values never reach ReleaseGuard evidence.",
	}
}

func (gitleaksAdapter) Applicable(model.ProjectProfile) (bool, string) { return true, "" }

func (gitleaksAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	report := filepath.Join(rc.TempDir, "gitleaks.json")
	mode := []string{"dir", rc.Root}
	if rc.Options.GitleaksHistory {
		mode = []string{"git", rc.Root}
	}
	args := append(mode, "--report-format", "json", "--report-path", report, "--redact", "--no-banner", "--exit-code", "0", "--log-level", "error")
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		return failed(out, "gitleaks produced no report")
	}
	out.Raw = raw
	var leaks []struct {
		RuleID      string
		Description string
		File        string
		StartLine   int
		EndLine     int
		StartColumn int
		Fingerprint string
		Commit      string
	}
	if err := json.Unmarshal(raw, &leaks); err != nil {
		return failed(out, "unparseable gitleaks report: "+err.Error())
	}
	for _, l := range leaks {
		rel := Rel(rc.Root, l.File)
		if isIgnoredPath(rel) {
			continue
		}
		conf := model.ConfidenceHigh
		if strings.HasPrefix(l.RuleID, "generic") {
			conf = model.ConfidenceMedium
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "gitleaks." + l.RuleID, Title: "Secret detected: " + l.RuleID, Description: l.Description,
			Severity: model.SeverityHigh, Confidence: conf, Kind: model.KindDetected,
			Path: rel, Line: l.StartLine, EndLine: l.EndLine, Column: l.StartColumn,
			CWE: []string{"CWE-798"}, References: cweRefs([]string{"CWE-798"}),
			Recommendation: "Remove the secret from the repository, rotate it, and load it from a secret manager or environment.",
			ControlID:      "RG-05.C1", Fingerprint: l.Commit + ":" + rel + ":" + l.RuleID,
		})
	}
	return out, nil
}

type osvAdapter struct{}

func (osvAdapter) Definition() Definition {
	return Definition{
		ID: "osv-scanner", Name: "OSV-Scanner", Kind: "external", Binary: "osv-scanner", Homepage: "https://google.github.io/osv-scanner/",
		License: "Apache-2.0", Capabilities: []string{"dependency-vulnerabilities", "sbom"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install osv-scanner", "brew install osv-scanner"},
		Network: "sends package names and versions to api.osv.dev when network=metadata; offline mode needs a previously downloaded database",
		Risk:    RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "exit 128 (no lockfile) leaves the control NOT_EXECUTED; other errors mark it ERROR", VersionArgs: []string{"--version"},
	}
}

func (osvAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if len(p.Components) == 0 {
		return false, "no package manifest found"
	}
	return true, ""
}

func (osvAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	manifestLines := fileLines{}
	args := []string{"scan", "source", "-r", "--format", "json"}
	if rc.Offline() {
		args = append(args, "--offline", "--offline-vulnerabilities")
	}
	args = append(append(args, osvExcludes(rc)...), rc.Root)
	var env map[string]string
	if dir := OSVCacheDir(); dir != "" {
		env = map[string]string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": dir}
	}
	out, err := run(ctx, rc, rc.Root, env, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	osvUnreadable(rc.Root, &out)
	if rc.Offline() && bytes.Contains(out.Stderr, []byte("no offline version of the OSV database")) {
		out.Status = model.ExecNoInput
		out.Reason = "offline mode without a cached vulnerability database: run 'releaseguard tools update-db' once with network"
		return out, nil
	}
	if out.ExitCode == osvNoPackages {
		out.Status = model.ExecNoInput
		out.Reason = "no supported lockfile found: commit a lockfile so dependencies can be checked"
		return out, nil
	}
	if out.ExitCode > 1 {
		if len(out.Unanalyzed) > 0 {
			return failed(out, fmt.Sprintf("osv-scanner exited with %d: %s %s", out.ExitCode, out.Unanalyzed[0].Path, out.Unanalyzed[0].Reason))
		}
		return failed(out, fmt.Sprintf("osv-scanner exited with %d", out.ExitCode))
	}
	var doc struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name, Version, Ecosystem string
				} `json:"package"`
				Groups []struct {
					IDs         []string `json:"ids"`
					Aliases     []string `json:"aliases"`
					MaxSeverity string   `json:"max_severity"`
				} `json:"groups"`
				Vulnerabilities []struct {
					ID       string   `json:"id"`
					Summary  string   `json:"summary"`
					Details  string   `json:"details"`
					Aliases  []string `json:"aliases"`
					Affected []struct {
						Package struct{ Name string } `json:"package"`
						Ranges  []struct {
							Events []map[string]string `json:"events"`
						} `json:"ranges"`
					} `json:"affected"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable osv-scanner output: "+err.Error())
	}
	for _, res := range doc.Results {
		rel := Rel(rc.Root, res.Source.Path)
		if isIgnoredPath(rel) {
			continue
		}
		for _, pkg := range res.Packages {
			line := manifestLines.lineOf(rc.Root, rel, pkg.Package.Name)
			for _, g := range pkg.Groups {
				if len(g.IDs) == 0 {
					continue
				}
				summary, fixed, cves := "", map[string]bool{}, []string{}
				for _, v := range pkg.Vulnerabilities {
					if !contains(g.IDs, v.ID) {
						continue
					}
					if summary == "" {
						summary = v.Summary
						if summary == "" {
							summary = firstSentence(v.Details)
						}
					}
					for _, a := range append([]string{v.ID}, v.Aliases...) {
						if strings.HasPrefix(a, "CVE-") && !contains(cves, a) {
							cves = append(cves, a)
						}
					}
					for _, af := range v.Affected {
						if !strings.EqualFold(af.Package.Name, pkg.Package.Name) {
							continue
						}
						for _, r := range af.Ranges {
							for _, e := range r.Events {
								if f := e["fixed"]; f != "" {
									fixed[f] = true
								}
							}
						}
					}
				}
				sev, conf := cvssSeverity(g.MaxSeverity)
				id := g.IDs[0]
				refs := []model.Reference{{Standard: "OSV", ID: id}}
				for _, c := range cves {
					refs = append(refs, model.Reference{Standard: "CVE", ID: c})
				}
				rec := fmt.Sprintf("Upgrade %s beyond %s.", pkg.Package.Name, pkg.Package.Version)
				if len(fixed) > 0 {
					rec = fmt.Sprintf("Upgrade %s from %s to a fixed version (%s).", pkg.Package.Name, pkg.Package.Version, strings.Join(sortedKeys(fixed), ", "))
				}
				title := fmt.Sprintf("%s %s: %s", pkg.Package.Name, pkg.Package.Version, id)
				if summary != "" {
					title += " " + summary
				}
				out.Findings = append(out.Findings, RawFinding{
					RuleID: "osv." + id, Title: title, Description: summary, Severity: sev, Confidence: conf, Kind: model.KindDetected,
					Path: rel, Line: line, References: refs, Recommendation: rec, ControlID: "RG-04.C1",
					Fingerprint: "osv:" + rel + ":" + pkg.Package.Ecosystem + ":" + pkg.Package.Name + ":" + strings.Join(g.IDs, ","),
				})
			}
		}
	}
	return out, nil
}

const osvNoPackages = 128

func osvExcludes(rc RunContext) []string {
	var args []string
	for _, d := range sortedIgnored() {
		args = append(args, "--x-exclude", d)
	}
	// osv-scanner matches exclusion globs against the path relative to the filesystem root.
	base := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(rc.Root, filepath.VolumeName(rc.Root))), "/")
	for _, e := range rc.Exclude {
		if e = strings.Trim(strings.TrimPrefix(e, "./"), "/"); e != "" {
			args = append(args, "--x-exclude", "g:"+path.Join(base, e))
		}
	}
	return args
}

var osvExtractionError = regexp.MustCompile(`(?m)^Error during extraction: \(extracting as [^)]*\) (.+?): (.+)$`)

func osvUnreadable(root string, out *Output) {
	for _, m := range osvExtractionError.FindAllSubmatch(out.Stderr, -1) {
		p := string(m[1])
		if !filepath.IsAbs(p) {
			p = filepath.VolumeName(root) + string(filepath.Separator) + p
		}
		out.unanalyzed(Rel(root, p), 0, "unreadable dependency file: "+string(m[2]))
	}
}

func cvssSeverity(score string) (model.Severity, model.Confidence) {
	v, err := strconv.ParseFloat(score, 64)
	if err != nil {
		return model.SeverityMedium, model.ConfidenceMedium
	}
	switch {
	case v >= 9:
		return model.SeverityCritical, model.ConfidenceHigh
	case v >= 7:
		return model.SeverityHigh, model.ConfidenceHigh
	case v >= 4:
		return model.SeverityMedium, model.ConfidenceHigh
	case v > 0:
		return model.SeverityLow, model.ConfidenceHigh
	}
	return model.SeverityMedium, model.ConfidenceMedium
}

type trivyAdapter struct{}

func (trivyAdapter) Definition() Definition {
	return Definition{
		ID: "trivy", Name: "Trivy (config scanning)", Kind: "external", Binary: "trivy", Homepage: "https://trivy.dev",
		License: "Apache-2.0", Capabilities: []string{"iac-misconfiguration", "dockerfile", "kubernetes", "terraform", "helm"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install trivy", "brew install trivy"},
		Network: "downloads the misconfiguration check bundle when network=metadata", Risk: RiskPassive,
		Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Only `trivy config` is used; dependency vulnerabilities come from OSV-Scanner to avoid duplicate findings.",
	}
}

func (trivyAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if p.Has("iac") || p.Has("containers") || p.Has("kubernetes") {
		return true, ""
	}
	return false, "no container or infrastructure-as-code files"
}

func (trivyAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	args := []string{"config", "--format", "json", "--exit-code", "0", "--skip-version-check", "--disable-telemetry"}
	for _, d := range sortedIgnored() {
		args = append(args, "--skip-dirs", "**/"+d)
	}
	if rc.Offline() {
		args = append(args, "--skip-check-update")
	}
	args = append(args, rc.Root)
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	if out.ExitCode != 0 {
		return failed(out, fmt.Sprintf("trivy exited with %d", out.ExitCode))
	}
	for _, m := range trivyParseError.FindAllSubmatch(out.Stderr, -1) {
		out.unanalyzed(Rel(rc.Root, string(m[1])), 0, "syntax error")
	}
	var doc struct {
		Results []struct {
			Target            string
			Misconfigurations []struct {
				ID, AVDID, Title, Description, Message, Resolution, Severity, Status, PrimaryURL string
				CauseMetadata                                                                    struct{ StartLine, EndLine int }
			}
		}
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable trivy output: "+err.Error())
	}
	for _, r := range doc.Results {
		rel := Rel(rc.Root, r.Target)
		if isIgnoredPath(rel) {
			continue
		}
		for _, m := range r.Misconfigurations {
			if m.Status != "FAIL" {
				continue
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "trivy." + m.ID, Title: m.Title + ": " + m.Message, Description: m.Description,
				Severity: severityFromWord(m.Severity), Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: m.CauseMetadata.StartLine, EndLine: m.CauseMetadata.EndLine,
				Recommendation: m.Resolution, References: []model.Reference{{Standard: "AVD", ID: m.ID}}, ControlID: "RG-16.C4",
			})
		}
	}
	return out, nil
}

var trivyParseError = regexp.MustCompile(`(?m)\tERROR\t.*(?:Failed to parse file|Error parsing file).*?file_path="([^"]+)"`)

type zizmorAdapter struct{}

func (zizmorAdapter) Definition() Definition {
	return Definition{
		ID: "zizmor", Name: "zizmor", Kind: "external", Binary: "zizmor", Homepage: "https://docs.zizmor.sh",
		License: "MIT", Capabilities: []string{"github-actions-security"}, Platforms: allPlatforms,
		Install: []string{"pipx install zizmor", "brew install zizmor", "cargo install zizmor"}, Network: "none (runs with --offline)",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "exit codes 10-14 mean findings; other non-zero codes mark the control ERROR", VersionArgs: []string{"--version"},
	}
}

func (zizmorAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "github-workflow", "no GitHub Actions workflows")
}

func (zizmorAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	args := append([]string{"--format", "json", "--offline", "--no-progress"}, abs(rc.Root, groupFiles(rc.Profile, "github-workflow"))...)
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	if out.ExitCode != 0 && (out.ExitCode < 10 || out.ExitCode > 14) {
		return failed(out, fmt.Sprintf("zizmor exited with %d: %s", out.ExitCode, out.Reason))
	}
	if bytes.Contains(out.Stderr, []byte("failed to parse input")) {
		for _, w := range groupFiles(rc.Profile, "github-workflow") {
			if !bytes.Contains(out.Stderr, []byte("completed "+abs(rc.Root, []string{w})[0]+"\n")) {
				out.unanalyzed(w, 0, "invalid workflow")
			}
		}
	}
	var doc []struct {
		Ident          string `json:"ident"`
		Desc           string `json:"desc"`
		URL            string `json:"url"`
		Determinations struct {
			Confidence string `json:"confidence"`
			Severity   string `json:"severity"`
		} `json:"determinations"`
		Locations []struct {
			Symbolic struct {
				Key struct {
					Local struct {
						Path string `json:"verbatim_path"`
					} `json:"Local"`
				} `json:"key"`
				Annotation string `json:"annotation"`
				Kind       string `json:"kind"`
			} `json:"symbolic"`
			Concrete struct {
				Location struct {
					Start struct{ Row, Column int } `json:"start_point"`
					End   struct{ Row int }         `json:"end_point"`
				} `json:"location"`
			} `json:"concrete"`
		} `json:"locations"`
		Ignored bool `json:"ignored"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable zizmor output: "+err.Error())
	}
	supplyChain := map[string]bool{"unpinned-uses": true, "known-vulnerable-actions": true, "impostor-commit": true, "ref-confusion": true, "stale-action-refs": true, "unpinned-images": true}
	for _, z := range doc {
		if z.Ignored || len(z.Locations) == 0 {
			continue
		}
		loc := z.Locations[0]
		for _, l := range z.Locations {
			if l.Symbolic.Kind == "Primary" {
				loc = l
				break
			}
		}
		sev := severityFromWord(z.Determinations.Severity)
		if strings.EqualFold(z.Determinations.Severity, "informational") || strings.EqualFold(z.Determinations.Severity, "unknown") {
			sev = model.SeverityInfo
		}
		f := RawFinding{
			RuleID: "zizmor." + z.Ident, Title: z.Desc, Description: strings.TrimSpace(z.Desc + ": " + loc.Symbolic.Annotation),
			Severity: sev, Confidence: confidenceFromWord(z.Determinations.Confidence), Kind: model.KindDetected,
			Path: Rel(rc.Root, loc.Symbolic.Key.Local.Path), Line: loc.Concrete.Location.Start.Row + 1, EndLine: loc.Concrete.Location.End.Row + 1,
			Recommendation: "See " + z.URL, ControlID: "RG-16.C3", Related: []string{"RG-04.C4"},
		}
		if supplyChain[z.Ident] {
			f.ControlID, f.Related = "RG-04.C4", []string{"RG-16.C3"}
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}

type actionlintAdapter struct{}

func (actionlintAdapter) Definition() Definition {
	return Definition{
		ID: "actionlint", Name: "actionlint", Kind: "external", Binary: "actionlint", Homepage: "https://github.com/rhysd/actionlint",
		License: "MIT", Capabilities: []string{"github-actions-validation"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install actionlint", "brew install actionlint"}, Network: "none",
		Risk: RiskPassive, Timeout: 3 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "exit 1 means findings; higher codes mark the control ERROR", VersionArgs: []string{"-version"},
	}
}

func (actionlintAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "github-workflow", "no GitHub Actions workflows")
}

func (actionlintAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	args := append([]string{"-format", "{{json .}}", "-no-color"}, abs(rc.Root, groupFiles(rc.Profile, "github-workflow"))...)
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	if out.ExitCode > 1 {
		return failed(out, fmt.Sprintf("actionlint exited with %d: %s", out.ExitCode, out.Reason))
	}
	var doc []struct {
		Message  string `json:"message"`
		Filepath string `json:"filepath"`
		Line     int    `json:"line"`
		Column   int    `json:"column"`
		Kind     string `json:"kind"`
	}
	if len(bytes.TrimSpace(out.Raw)) > 0 {
		if err := json.Unmarshal(out.Raw, &doc); err != nil {
			return failed(out, "unparseable actionlint output: "+err.Error())
		}
	}
	for _, a := range doc {
		if strings.HasPrefix(a.Message, "could not parse as YAML") {
			out.unanalyzed(Rel(rc.Root, a.Filepath), a.Line, "invalid YAML")
		}
		sev, rule := model.SeverityMedium, "actionlint."+a.Kind
		switch {
		case strings.Contains(a.Message, "potentially untrusted"):
			sev, rule = model.SeverityHigh, "actionlint.untrusted-input"
		case a.Kind == "shellcheck":
			sev = model.SeverityLow
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: rule, Title: firstSentence(a.Message), Description: a.Message,
			Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: Rel(rc.Root, a.Filepath), Line: a.Line, Column: a.Column, ControlID: "RG-16.C2",
		})
	}
	return out, nil
}

type hadolintAdapter struct{}

func (hadolintAdapter) Definition() Definition {
	return Definition{
		ID: "hadolint", Name: "Hadolint", Kind: "external", Binary: "hadolint", Homepage: "https://github.com/hadolint/hadolint",
		License: "GPL-3.0 (invoked as a separate program, never linked or redistributed)", Capabilities: []string{"dockerfile-lint"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install hadolint", "brew install hadolint"}, Network: "none",
		Risk: RiskPassive, Timeout: 3 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
	}
}

func (hadolintAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "dockerfile", "no Dockerfile")
}

func (hadolintAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	args := append([]string{"--format", "json", "--no-fail"}, abs(rc.Root, groupFiles(rc.Profile, "dockerfile"))...)
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc []struct {
		Code    string `json:"code"`
		File    string `json:"file"`
		Level   string `json:"level"`
		Line    int    `json:"line"`
		Column  int    `json:"column"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable hadolint output: "+err.Error())
	}
	for _, h := range doc {
		sev := map[string]model.Severity{"error": model.SeverityMedium, "warning": model.SeverityLow}[h.Level]
		if sev == "" {
			sev = model.SeverityInfo
		}
		if h.Code == "DL1000" {
			out.unanalyzed(Rel(rc.Root, h.File), h.Line, "syntax error")
		}
		if h.Code == "DL3002" {
			sev = model.SeverityMedium
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "hadolint." + h.Code, Title: firstSentence(h.Message), Description: h.Message,
			Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: Rel(rc.Root, h.File), Line: h.Line, Column: h.Column, ControlID: "RG-16.C1",
			References: []model.Reference{{Standard: "Hadolint", ID: h.Code}},
		})
	}
	return out, nil
}

type shellcheckAdapter struct{}

func (shellcheckAdapter) Definition() Definition {
	return Definition{
		ID: "shellcheck", Name: "ShellCheck", Kind: "external", Binary: "shellcheck", Homepage: "https://www.shellcheck.net",
		License: "GPL-3.0 (invoked as a separate program, never linked or redistributed)", Capabilities: []string{"shell-lint"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install shellcheck", "brew install shellcheck", "apt install shellcheck"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json1",
		OnError: "exit 1 means findings; higher codes mark the control ERROR", VersionArgs: []string{"--version"},
	}
}

func (shellcheckAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "shell", "no shell scripts")
}

func (shellcheckAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	files := groupFiles(rc.Profile, "shell")
	var combined Output
	var raws [][]byte
	for start := 0; start < len(files); start += 200 {
		end := min(start+200, len(files))
		args := append([]string{"--format=json1"}, abs(rc.Root, files[start:end])...)
		out, err := run(ctx, rc, rc.Root, nil, args...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if out.ExitCode > 1 {
			return failed(out, fmt.Sprintf("shellcheck exited with %d", out.ExitCode))
		}
		combined.Command, combined.ExitCode, combined.Status = out.Command, out.ExitCode, out.Status
		raws = append(raws, out.Raw)
		var doc struct {
			Comments []struct {
				File    string `json:"file"`
				Line    int    `json:"line"`
				EndLine int    `json:"endLine"`
				Column  int    `json:"column"`
				Level   string `json:"level"`
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"comments"`
		}
		if err := json.Unmarshal(out.Raw, &doc); err != nil {
			return failed(out, "unparseable shellcheck output: "+err.Error())
		}
		for _, c := range doc.Comments {
			if reason := shellcheckUnparsed[c.Code]; reason != "" {
				combined.unanalyzed(Rel(rc.Root, c.File), c.Line, reason)
			}
			sev := map[string]model.Severity{"error": model.SeverityMedium, "warning": model.SeverityLow}[c.Level]
			if sev == "" {
				sev = model.SeverityInfo
			}
			code := fmt.Sprintf("SC%d", c.Code)
			combined.Findings = append(combined.Findings, RawFinding{
				RuleID: "shellcheck." + code, Title: firstSentence(c.Message), Description: c.Message,
				Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: Rel(rc.Root, c.File), Line: c.Line, EndLine: c.EndLine, Column: c.Column, ControlID: "RG-02.C3",
				References: []model.Reference{{Standard: "ShellCheck", ID: code}},
			})
		}
	}
	combined.Raw = bytes.Join(raws, []byte("\n"))
	return combined, nil
}

var shellcheckUnparsed = map[int]string{
	1071: "shell dialect not supported", 1072: "syntax error", 1073: "syntax error", 1088: "syntax error", 1089: "syntax error",
}

type ruffAdapter struct{}

func (ruffAdapter) Definition() Definition {
	return Definition{
		ID: "ruff", Name: "Ruff", Kind: "external", Binary: "ruff", Homepage: "https://docs.astral.sh/ruff/",
		License: "MIT", Capabilities: []string{"python-lint"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install ruff", "pipx install ruff", "brew install ruff"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Honors the project's Ruff configuration, which cannot load code.",
	}
}

func (ruffAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "python", "no Python files")
}

func (ruffAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	args := []string{"check", "--output-format=json", "--exit-zero", "--no-cache", "--force-exclude"}
	for _, e := range rc.Exclude {
		args = append(args, "--extend-exclude", e)
	}
	if rc.Profile.Has(discovery.GroupDjango) {
		args = append(args, "--extend-select", "DJ006,DJ007")
	}
	args = append(args, rc.Root)
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	if out.ExitCode != 0 {
		return failed(out, fmt.Sprintf("ruff exited with %d: %s", out.ExitCode, out.Reason))
	}
	var doc []struct {
		Code     string                    `json:"code"`
		Message  string                    `json:"message"`
		Filename string                    `json:"filename"`
		URL      string                    `json:"url"`
		Location struct{ Row, Column int } `json:"location"`
		End      struct{ Row int }         `json:"end_location"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable ruff output: "+err.Error())
	}
	for _, r := range doc {
		sev := model.SeverityLow
		switch {
		case r.Code == "" || r.Code == "invalid-syntax":
			sev = model.SeverityMedium
			out.unanalyzed(Rel(rc.Root, r.Filename), r.Location.Row, "syntax error")
		case strings.HasPrefix(r.Code, "E9"):
			sev = model.SeverityHigh
		case r.Code == "F821" || r.Code == "F811" || r.Code == "F823" || strings.HasPrefix(r.Code, "DJ") || strings.HasPrefix(r.Code, "PLE"):
			sev = model.SeverityMedium
		case strings.HasPrefix(r.Code, "E") || strings.HasPrefix(r.Code, "W") || strings.HasPrefix(r.Code, "I"):
			sev = model.SeverityInfo
		}
		code := r.Code
		if code == "" {
			code = "syntax-error"
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "ruff." + code, Title: firstSentence(r.Message), Description: r.Message,
			Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: Rel(rc.Root, r.Filename), Line: r.Location.Row, EndLine: r.End.Row, Column: r.Location.Column,
			ControlID: "RG-02.C1", Recommendation: "See " + r.URL,
		})
	}
	return out, nil
}

type banditAdapter struct{}

func (banditAdapter) Definition() Definition {
	return Definition{
		ID: "bandit", Name: "Bandit", Kind: "external", Binary: "bandit", Homepage: "https://bandit.readthedocs.io",
		License: "Apache-2.0", Capabilities: []string{"python-sast"}, Platforms: allPlatforms,
		Install: []string{"pipx install bandit", "uv tool install bandit"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "exit 1 means findings; other codes mark the control ERROR", VersionArgs: []string{"--version"},
	}
}

func (banditAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "python", "no Python files")
}

func (banditAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	excludes := []string{}
	for _, d := range sortedIgnored() {
		excludes = append(excludes, "*/"+d+"/*")
	}
	args := []string{"-r", "-f", "json", "-q", "-x", strings.Join(excludes, ","), rc.Root}
	out, err := run(ctx, rc, rc.Root, nil, args...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	if out.ExitCode > 1 {
		return failed(out, fmt.Sprintf("bandit exited with %d", out.ExitCode))
	}
	var doc struct {
		Results []struct {
			Filename   string `json:"filename"`
			LineNumber int    `json:"line_number"`
			Column     int    `json:"col_offset"`
			Severity   string `json:"issue_severity"`
			Confidence string `json:"issue_confidence"`
			Text       string `json:"issue_text"`
			TestID     string `json:"test_id"`
			MoreInfo   string `json:"more_info"`
			CWE        struct {
				ID int `json:"id"`
			} `json:"issue_cwe"`
		} `json:"results"`
		Errors []struct {
			Filename string `json:"filename"`
			Reason   string `json:"reason"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable bandit output: "+err.Error())
	}
	for _, e := range doc.Errors {
		out.unanalyzed(Rel(rc.Root, e.Filename), 0, e.Reason)
	}
	for _, b := range doc.Results {
		var cwes []string
		if b.CWE.ID > 0 {
			cwes = []string{fmt.Sprintf("CWE-%d", b.CWE.ID)}
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "bandit." + b.TestID, Title: firstSentence(b.Text), Description: b.Text,
			Severity: severityFromWord(b.Severity), Confidence: confidenceFromWord(b.Confidence), Kind: model.KindDetected,
			Path: Rel(rc.Root, b.Filename), Line: b.LineNumber, Column: b.Column + 1,
			CWE: cwes, References: cweRefs(cwes), Recommendation: "See " + b.MoreInfo,
			ControlID: "RG-05.C3", Related: relatedControls(cwes),
		})
	}
	return out, nil
}

type golangciAdapter struct{}

func (golangciAdapter) Definition() Definition {
	return Definition{
		ID: "golangci-lint", Name: "golangci-lint", Kind: "external", Binary: "golangci-lint", Homepage: "https://golangci-lint.run",
		License: "GPL-3.0 (invoked as a separate program, never linked or redistributed)", Capabilities: []string{"go-lint", "go-sast"}, Platforms: allPlatforms,
		Install: []string{"brew install golangci-lint", "see https://golangci-lint.run/welcome/install/"},
		Network: "none (GOTOOLCHAIN=local, GOFLAGS=-mod=readonly, GOPROXY=off when offline)", Risk: RiskLoadsProject,
		Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Runs with --no-config and a fixed linter set: a repository .golangci.yml could otherwise load plugins.",
	}
}

func (golangciAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	for _, c := range p.Components {
		if c.Ecosystem == "go" {
			return true, ""
		}
	}
	return false, "no go.mod"
}

func (golangciAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	env := goEnv(rc)
	var combined Output
	var raws [][]byte
	for _, c := range rc.Profile.Components {
		if c.Ecosystem != "go" || isIgnoredPath(c.Path) {
			continue
		}
		dir := filepath.Join(rc.Root, filepath.FromSlash(c.Path))
		args := []string{"run", "--no-config", "--output.json.path", "stdout", "--output.text.path", "", "--issues-exit-code", "0",
			"--default", "standard", "--enable", "gosec,bodyclose,errorlint", "--show-stats=false", "./..."}
		out, err := run(ctx, rc, dir, env, args...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if out.ExitCode != 0 {
			return failed(out, fmt.Sprintf("golangci-lint exited with %d in %s: %s", out.ExitCode, c.Path, out.Reason))
		}
		combined.Command, combined.Status = out.Command, out.Status
		raws = append(raws, out.Raw)
		var doc struct {
			Issues []struct {
				FromLinter string `json:"FromLinter"`
				Text       string `json:"Text"`
				Severity   string `json:"Severity"`
				Pos        struct {
					Filename     string
					Line, Column int
				} `json:"Pos"`
			} `json:"Issues"`
		}
		if err := json.Unmarshal(firstJSONObject(out.Raw), &doc); err != nil {
			return failed(out, "unparseable golangci-lint output: "+err.Error())
		}
		for _, i := range doc.Issues {
			if i.FromLinter == "typecheck" {
				combined.unanalyzed(Rel(rc.Root, filepath.Join(dir, i.Pos.Filename)), i.Pos.Line, "does not compile: "+firstLine(strings.TrimPrefix(i.Text, ": ")))
				continue
			}
			rule := "golangci." + i.FromLinter
			if m := gosecCode.FindString(i.Text); m != "" && i.FromLinter == "gosec" {
				rule += "." + strings.TrimSuffix(m, ":")
			}
			f := RawFinding{
				RuleID: rule, Title: firstSentence(i.Text), Description: i.Text,
				Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: Rel(rc.Root, filepath.Join(dir, i.Pos.Filename)), Line: i.Pos.Line, Column: i.Pos.Column, ControlID: "RG-02.C2",
			}
			switch i.FromLinter {
			case "gosec":
				f.ControlID, f.Severity, f.Confidence = "RG-05.C2", model.SeverityMedium, model.ConfidenceMedium
				if cwe := gosecCWE(i.Text); cwe != "" {
					f.CWE = []string{cwe}
					f.References = cweRefs(f.CWE)
				}
			case "staticcheck", "govet", "bodyclose":
				f.Severity = model.SeverityMedium
			}
			combined.Findings = append(combined.Findings, f)
		}
	}
	combined.Raw = bytes.Join(raws, []byte("\n"))
	return combined, nil
}

// goEnv keeps Go tools from editing go.mod, switching toolchains or running cgo directives of the audited code.
func goEnv(rc RunContext) map[string]string {
	env := map[string]string{"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly", "CGO_ENABLED": "0"}
	if rc.Offline() {
		env["GOPROXY"] = "off"
	}
	for _, k := range []string{"GOPATH", "GOMODCACHE", "GOCACHE", "GOROOT"} {
		if v, ok := os.LookupEnv(k); ok {
			env[k] = v
		}
	}
	return env
}

var gosecRule = regexp.MustCompile(`^G(\d{3})`)

var gosecCode = regexp.MustCompile(`^G\d{3}:`)

func gosecCWE(text string) string {
	m := gosecRule.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return map[string]string{"101": "CWE-798", "201": "CWE-89", "202": "CWE-89", "204": "CWE-78", "304": "CWE-22", "401": "CWE-328", "402": "CWE-295", "501": "CWE-327"}[m[1]]
}

func firstJSONObject(b []byte) []byte {
	b = bytes.TrimSpace(b)
	if i := bytes.IndexByte(b, '{'); i > 0 {
		b = b[i:]
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return b
	}
	return raw
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
