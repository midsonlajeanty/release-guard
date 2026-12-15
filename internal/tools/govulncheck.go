package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type govulncheckAdapter struct{}

const goStdlib = "stdlib"

func (govulncheckAdapter) Definition() Definition {
	return Definition{
		ID: "govulncheck", Name: "govulncheck", Kind: "external", Binary: "govulncheck", Homepage: "https://go.dev/doc/security/vuln/",
		License: "BSD-3-Clause", Capabilities: []string{"dependency-vulnerabilities", "reachability"}, Platforms: allPlatforms,
		Install: []string{"go install golang.org/x/vuln/cmd/govulncheck@latest"},
		Network: "requests entries for the module paths in use from vuln.go.dev, and missing modules from the Go proxy, when network=metadata; does not run offline",
		Risk:    RiskPassive, Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json",
		OnError: "offline leaves the control NOT_EXECUTED; other errors mark it ERROR", VersionFromBuildInfo: true,
		Notes: "Reports a vulnerability only when the code reaches the vulnerable function. Standard library results depend on the local Go version.",
	}
}

func (govulncheckAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return golangciAdapter{}.Applicable(p)
}

type vulnFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		Filename     string
		Line, Column int
	} `json:"position"`
}

type vulnReach struct {
	id, fixed string
	trace     []vulnFrame
}

func (v vulnReach) called() bool { return v.trace[0].Function != "" }

func (govulncheckAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if rc.Offline() {
		return Output{Status: model.ExecNoInput, Reason: "needs the Go vulnerability database (vuln.go.dev): not available offline"}, nil
	}
	env := goEnv(rc)
	combined := Output{Status: model.ExecOK}
	var raws [][]byte
	for _, c := range rc.Profile.Components {
		if c.Ecosystem != "go" || isIgnoredPath(c.Path) {
			continue
		}
		dir := filepath.Join(rc.Root, filepath.FromSlash(c.Path))
		out, err := run(ctx, rc, dir, env, "-format", "json", "./...")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if out.ExitCode != 0 {
			return failed(out, fmt.Sprintf("govulncheck exited with %d in %s: %s", out.ExitCode, c.Path, out.Reason))
		}
		summaries, reaches, err := parseGovulncheck(out.Raw)
		if err != nil {
			return failed(out, "unparseable govulncheck output: "+err.Error())
		}
		combined.Command = out.Command
		raws = append(raws, out.Raw)
		combined.Findings = append(combined.Findings, vulnFindings(rc.Root, dir, summaries, reaches)...)
	}
	combined.Raw = bytes.Join(raws, []byte("\n"))
	return combined, nil
}

func parseGovulncheck(raw []byte) (map[string]string, []vulnReach, error) {
	summaries := map[string]string{}
	best := map[string]vulnReach{}
	var order []string
	dec := json.NewDecoder(bytes.NewReader(raw))
	sawConfig := false
	for {
		var msg struct {
			Config *struct{} `json:"config"`
			OSV    *struct {
				ID, Summary string
			} `json:"osv"`
			Finding *struct {
				OSV   string      `json:"osv"`
				Fixed string      `json:"fixed_version"`
				Trace []vulnFrame `json:"trace"`
			} `json:"finding"`
		}
		err := dec.Decode(&msg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		sawConfig = sawConfig || msg.Config != nil
		if msg.OSV != nil {
			summaries[msg.OSV.ID] = msg.OSV.Summary
		}
		if msg.Finding == nil || len(msg.Finding.Trace) == 0 {
			continue
		}
		v := vulnReach{id: msg.Finding.OSV, fixed: msg.Finding.Fixed, trace: msg.Finding.Trace}
		key := v.id + "|" + v.trace[0].Module
		old, seen := best[key]
		if !seen {
			order = append(order, key)
		}
		if !seen || (v.called() && (!old.called() || len(v.trace) < len(old.trace))) {
			best[key] = v
		}
	}
	if !sawConfig {
		return nil, nil, errors.New("missing config message")
	}
	sort.Strings(order)
	out := make([]vulnReach, len(order))
	for i, k := range order {
		out[i] = best[k]
	}
	return summaries, out, nil
}

func vulnFindings(root, dir string, summaries map[string]string, reaches []vulnReach) []RawFinding {
	manifest := Rel(root, filepath.Join(dir, "go.mod"))
	var findings []RawFinding
	var std, unreached []vulnReach
	for _, v := range reaches {
		switch {
		case !v.called():
			unreached = append(unreached, v)
		case v.trace[0].Module == goStdlib:
			std = append(std, v)
		default:
			findings = append(findings, calledFinding(root, dir, manifest, summaries[v.id], v))
		}
	}
	if len(std) > 0 {
		version := strings.TrimPrefix(std[0].trace[0].Version, "v")
		findings = append(findings, RawFinding{
			RuleID: "govulncheck.stdlib", Title: fmt.Sprintf("Go %s standard library: %d known vulnerabilities reached by the code", version, len(std)),
			Description: "Reached: " + vulnList(std) + ". The version is the Go toolchain on the machine that ran the audit.",
			Severity:    model.SeverityMedium, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: manifest, References: vulnRefs(std), ControlID: "RG-04.C6", Fingerprint: "govulncheck:stdlib:" + manifest,
			Recommendation: "Build the release with Go " + newestFix(std) + " or later.",
		})
	}
	if len(unreached) > 0 {
		findings = append(findings, RawFinding{
			RuleID: "govulncheck.not-reached", Title: fmt.Sprintf("%d known vulnerabilities in required modules are not reached by the code", len(unreached)),
			Description: "Not reached: " + vulnList(unreached) + ". Static analysis does not see calls made through reflection or unsafe code.",
			Severity:    model.SeverityInfo, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
			Path: manifest, ControlID: "RG-04.C6", Fingerprint: "govulncheck:not-reached:" + manifest,
			Recommendation: "Upgrade when convenient; use this list to prioritize the OSV-Scanner findings.",
		})
	}
	return findings
}

func calledFinding(root, dir, manifest, summary string, v vulnReach) RawFinding {
	vuln := v.trace[0]
	symbol := vuln.Function
	if vuln.Receiver != "" {
		symbol = strings.TrimPrefix(vuln.Receiver, "*") + "." + symbol
	}
	f := RawFinding{
		RuleID: "govulncheck." + v.id, Title: fmt.Sprintf("%s %s: the code reaches %s (%s)", vuln.Module, vuln.Version, v.id, symbol),
		Description: strings.TrimSpace(summary + " Vulnerable function reached: " + vuln.Package + "." + symbol + "."),
		Severity:    model.SeverityHigh, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
		Path: manifest, References: vulnRefs([]vulnReach{v}), ControlID: "RG-04.C6",
		Fingerprint: "govulncheck:" + manifest + ":" + vuln.Module + ":" + v.id, Recommendation: "No fixed version is published: remove the call or replace " + vuln.Module + ".",
	}
	if v.fixed != "" {
		f.Recommendation = fmt.Sprintf("Upgrade %s from %s to %s or later.", vuln.Module, vuln.Version, v.fixed)
	}
	if entry := v.trace[len(v.trace)-1]; len(v.trace) > 1 && entry.Position != nil {
		f.Path, f.Line, f.Column = Rel(root, filepath.Join(dir, filepath.FromSlash(entry.Position.Filename))), entry.Position.Line, entry.Position.Column
	}
	return f
}

func vulnList(vs []vulnReach) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = v.id + " (" + v.trace[0].Module
		if v.fixed != "" {
			parts[i] += ", fixed in " + v.fixed
		}
		parts[i] += ")"
	}
	return strings.Join(parts, ", ")
}

func vulnRefs(vs []vulnReach) []model.Reference {
	refs := make([]model.Reference, len(vs))
	for i, v := range vs {
		refs[i] = model.Reference{Standard: "OSV", ID: v.id}
	}
	return refs
}

func newestFix(vs []vulnReach) string {
	newest := ""
	for _, v := range vs {
		if f := strings.TrimPrefix(v.fixed, "v"); compareVersions(f, newest) > 0 {
			newest = f
		}
	}
	return newest
}

func compareVersions(a, b string) int {
	var x, y [3]int
	_, _ = fmt.Sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2])
	_, _ = fmt.Sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2])
	for i := range x {
		if x[i] != y[i] {
			return x[i] - y[i]
		}
	}
	return 0
}
