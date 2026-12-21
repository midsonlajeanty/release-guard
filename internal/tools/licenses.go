package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type licenseAdapter struct{}

func (licenseAdapter) Definition() Definition {
	return Definition{
		ID: "osv-licenses", Name: "OSV-Scanner (licenses)", Kind: "external", Binary: "osv-scanner", Homepage: "https://google.github.io/osv-scanner/",
		License: "Apache-2.0", Capabilities: []string{"dependency-licenses"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install osv-scanner", "brew install osv-scanner"},
		Network: "sends package names and versions to api.osv.dev and deps.dev when network=metadata; does not run offline",
		Risk:    RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "no lockfile or offline leaves the control NOT_EXECUTED; other errors mark it ERROR", VersionArgs: []string{"--version"},
		Notes: "Flags copyleft and unknown licenses for review. Whether a license fits depends on how the project is distributed: not legal advice.",
	}
}

func (licenseAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return osvAdapter{}.Applicable(p)
}

type licenseClass int

const (
	licensePermissive licenseClass = iota
	licenseWeak
	licenseUnknown
	licenseStrong
)

type licensedPackage struct{ manifest, name, version, license string }

func (licenseAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	manifestLines := fileLines{}
	if rc.Offline() {
		return Output{Status: model.ExecNoInput, Reason: "license data comes from deps.dev: not available offline"}, nil
	}
	args := append([]string{"scan", "source", "-r", "--format", "json", "--licenses", "--all-packages"}, osvExcludes(rc)...)
	out, err := run(ctx, rc, rc.Root, nil, append(args, rc.Root)...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	osvUnreadable(rc.Root, &out)
	if out.ExitCode == osvNoPackages {
		out.Status, out.Reason = model.ExecNoInput, "no supported lockfile found: commit a lockfile so licenses can be checked"
		return out, nil
	}
	if out.ExitCode > 1 {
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
				Groups   []string `json:"dependency_groups"`
				Licenses []string `json:"licenses"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil {
		return failed(out, "unparseable osv-scanner output: "+err.Error())
	}
	byClass := map[string]map[licenseClass][]licensedPackage{}
	for _, res := range doc.Results {
		rel := Rel(rc.Root, res.Source.Path)
		if isIgnoredPath(rel) {
			continue
		}
		for _, p := range res.Packages {
			if developmentOnly(p.Groups) || p.Package.Name == goStdlib {
				continue
			}
			class := classifyLicenses(p.Licenses)
			if class == licensePermissive {
				continue
			}
			if byClass[rel] == nil {
				byClass[rel] = map[licenseClass][]licensedPackage{}
			}
			byClass[rel][class] = append(byClass[rel][class], licensedPackage{rel, p.Package.Name, p.Package.Version, strings.Join(p.Licenses, ", ")})
		}
	}
	manifests := make([]string, 0, len(byClass))
	for m := range byClass {
		manifests = append(manifests, m)
	}
	sort.Strings(manifests)
	for _, m := range manifests {
		for _, p := range byClass[m][licenseStrong] {
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "osv-license.copyleft", Title: fmt.Sprintf("%s %s is under %s", p.name, p.version, p.license),
				Description: "Distributing software that includes this package can require releasing its source under the same license.",
				Severity:    model.SeverityMedium, Confidence: model.ConfidenceMedium, Kind: model.KindHeuristic,
				Path: m, Line: manifestLines.lineOf(rc.Root, m, p.name), ControlID: "RG-19.C3", Related: []string{"RG-04.C5"},
				Fingerprint:    "osv-license:" + m + ":" + p.name + ":" + p.license,
				Recommendation: "Check how the package is distributed with the project, then keep it, replace it or record the decision.",
			})
		}
		out.Findings = append(out.Findings, licenseGroup(m, "osv-license.weak-copyleft", "weak copyleft license", "Changes to these packages must stay under their license.", model.SeverityInfo, byClass[m][licenseWeak])...)
		out.Findings = append(out.Findings, licenseGroup(m, "osv-license.unknown", "license not identified", "Without a known license, the right to distribute these packages is unverified.", model.SeverityLow, byClass[m][licenseUnknown])...)
	}
	return out, nil
}

func licenseGroup(manifest, rule, what, why string, sev model.Severity, ps []licensedPackage) []RawFinding {
	if len(ps) == 0 {
		return nil
	}
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = p.name + " " + p.version + " (" + p.license + ")"
	}
	sort.Strings(names)
	return []RawFinding{{
		RuleID: rule, Title: fmt.Sprintf("%d package(s): %s", len(ps), what), Description: why + " Packages: " + strings.Join(names, "; ") + ".",
		Severity: sev, Confidence: model.ConfidenceMedium, Kind: model.KindDetected, Path: manifest, ControlID: "RG-19.C3", Related: []string{"RG-04.C5"},
		Fingerprint: "osv-license:" + manifest + ":" + rule, Recommendation: "Review the listed packages before distribution.",
	}}
}

func developmentOnly(groups []string) bool {
	for _, g := range groups {
		if g != "dev" && g != "test" && g != "development" {
			return false
		}
	}
	return len(groups) > 0
}

var (
	strongCopyleft = regexp.MustCompile(`(?i)^(A?GPL|SSPL|OSL|EUPL|CC-BY-(NC-)?SA|CC-BY-NC|Sleepycat|RPL)\b`)
	weakCopyleft   = regexp.MustCompile(`(?i)^(LGPL|MPL|EPL|CDDL|CPL|MS-RL)\b`)
	unknownLicense = regexp.MustCompile(`(?i)^(UNKNOWN|non-standard|NOASSERTION|)$`)
	licenseOr      = regexp.MustCompile(`(?i)\s+OR\s+`)
	licenseAnd     = regexp.MustCompile(`(?i)\s+AND\s+`)
)

func classifyLicenses(list []string) licenseClass {
	if len(list) == 0 {
		return licenseUnknown
	}
	worst := licensePermissive
	for _, l := range list {
		worst = max(worst, classifyExpression(l))
	}
	return worst
}

// classifyExpression ignores nesting: mixed AND and OR inside parentheses may be judged too strictly, never too loosely.
func classifyExpression(expr string) licenseClass {
	if strings.ContainsAny(expr, "()") {
		return classifyTerms(licenseAnd.Split(licenseOr.ReplaceAllString(strings.NewReplacer("(", "", ")", "").Replace(expr), " AND "), -1))
	}
	best := licenseStrong
	for _, alternative := range licenseOr.Split(expr, -1) {
		best = min(best, classifyTerms(licenseAnd.Split(alternative, -1)))
	}
	return best
}

func classifyTerms(terms []string) licenseClass {
	worst := licensePermissive
	for _, t := range terms {
		t = strings.TrimSpace(t)
		class := licensePermissive
		switch {
		case unknownLicense.MatchString(t):
			class = licenseUnknown
		case strongCopyleft.MatchString(t) && strings.Contains(strings.ToUpper(t), " WITH "), weakCopyleft.MatchString(t):
			class = licenseWeak
		case strongCopyleft.MatchString(t):
			class = licenseStrong
		}
		worst = max(worst, class)
	}
	return worst
}
