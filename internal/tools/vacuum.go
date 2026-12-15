package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type vacuumAdapter struct{}

func (vacuumAdapter) Definition() Definition {
	return Definition{
		ID: "vacuum", Name: "vacuum", Kind: "external", Binary: "vacuum", Homepage: "https://quobix.com/vacuum/",
		License: "MIT", Capabilities: []string{"openapi-lint"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install vacuum", "brew install daveshanley/vacuum/vacuum"}, Network: "none (remote references and update checks disabled)",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Never follows http references, and ignores the project's vacuum.conf.yaml. Local references are followed, including outside the project. Style remarks are grouped in one informational finding.",
	}
}

func (vacuumAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "openapi", "no OpenAPI document")
}

var vacuumRules = map[string]model.Severity{
	"duplicate-paths":                 model.SeverityMedium,
	"duplicated-entry-in-enum":        model.SeverityLow,
	"no-ambiguous-paths":              model.SeverityMedium,
	"no-eval-in-markdown":             model.SeverityMedium,
	"no-request-body":                 model.SeverityLow,
	"no-script-tags-in-markdown":      model.SeverityMedium,
	"oas-schema-check":                model.SeverityMedium,
	"oas2-operation-security-defined": model.SeverityMedium,
	"oas2-schema":                     model.SeverityMedium,
	"oas3-document-relationships":     model.SeverityMedium,
	"oas3-operation-security-defined": model.SeverityMedium,
	"oas3-schema":                     model.SeverityMedium,
	"oas3-valid-schema-example":       model.SeverityLow,
	"operation-operationId-unique":    model.SeverityMedium,
	"operation-parameters":            model.SeverityMedium,
	"operation-success-response":      model.SeverityLow,
	"path-declarations-must-exist":    model.SeverityMedium,
	"path-not-include-query":          model.SeverityMedium,
	"path-params":                     model.SeverityMedium,
	"resolving-references":            model.SeverityMedium,
	"typed-enum":                      model.SeverityLow,
}

type vacuumResult struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Source  string `json:"source"`
	Range   struct {
		Start struct {
			Line      int `json:"line"`
			Character int `json:"character"`
		} `json:"start"`
	} `json:"range"`
}

func (vacuumAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	combined := Output{Status: model.ExecOK}
	var raws [][]byte
	for _, spec := range groupFiles(rc.Profile, "openapi") {
		// vacuum loads vacuum.conf.yaml from its working directory even with --config, so it must start outside the repository.
		out, err := run(ctx, rc, rc.TempDir, nil, "spectral-report", "--remote=false", "--no-update-check", "--no-style", "--no-pretty", "--stdout", abs(rc.Root, []string{spec})[0])
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		combined.Command = out.Command
		var results []vacuumResult
		if json.Unmarshal(out.Raw, &results) != nil {
			if !bytes.Contains(append(out.Raw, out.Stderr...), []byte("ailed to parse specification")) {
				return failed(out, fmt.Sprintf("vacuum exited with %d on %s: %s", out.ExitCode, spec, out.Reason))
			}
			combined.unanalyzed(spec, 0, "not a valid OpenAPI document")
			continue
		}
		raws = append(raws, out.Raw)
		combined.vacuumFindings(rc, spec, results)
	}
	combined.Raw = bytes.Join(raws, []byte("\n"))
	return combined, nil
}

func (o *Output) vacuumFindings(rc RunContext, spec string, results []vacuumResult) {
	style := map[string]int{}
	total := 0
	for _, r := range results {
		sev, known := vacuumRules[r.Code]
		if !known {
			style[r.Code]++
			total++
			continue
		}
		if r.Code == "resolving-references" && strings.Contains(r.Message, "remote lookup") {
			o.unanalyzed(spec, r.Range.Start.Line, "remote reference not followed")
			continue
		}
		path := spec
		if r.Source != "" {
			src := r.Source
			if !filepath.IsAbs(src) {
				src = filepath.Join(rc.TempDir, src)
			}
			if rel := Rel(rc.Root, src); filepath.IsLocal(rel) {
				path = rel
			}
		}
		o.Findings = append(o.Findings, RawFinding{
			RuleID: "vacuum." + r.Code, Title: "API contract: " + r.Message, Description: r.Message,
			Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: path, Line: r.Range.Start.Line, Column: r.Range.Start.Character, ControlID: "RG-07.C5", Related: []string{"RG-07.C1"},
			Recommendation: "See https://quobix.com/vacuum/rules/",
		})
	}
	if total == 0 {
		return
	}
	names := make([]string, 0, len(style))
	for n, c := range style {
		names = append(names, fmt.Sprintf("%s (%d)", n, c))
	}
	sort.Strings(names)
	o.Findings = append(o.Findings, RawFinding{
		RuleID: "vacuum.style", Title: fmt.Sprintf("API contract: %d documentation and style remarks", total), Description: "Rules: " + strings.Join(names, ", ") + ".",
		Severity: model.SeverityInfo, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: spec, ControlID: "RG-07.C5",
		Fingerprint: "vacuum:style:" + spec, Recommendation: "Run vacuum on the document for the full list.",
	})
}
