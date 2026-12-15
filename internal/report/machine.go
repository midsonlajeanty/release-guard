package report

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations"`
	Properties  map[string]any    `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	Help             sarifText      `json:"help"`
	Properties       map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

var securitySeverity = map[model.Severity]string{model.SeverityCritical: "9.5", model.SeverityHigh: "8.0", model.SeverityMedium: "5.5", model.SeverityLow: "3.0", model.SeverityInfo: "0.0"}

func SARIF(w io.Writer, run *model.AuditRun) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range run.Findings {
		if f.Status == model.StatusFalsePositive {
			continue
		}
		if _, ok := rules[f.RuleID]; !ok {
			tags := []string{f.Category}
			for _, r := range f.References {
				if r.Standard == "CWE" {
					tags = append(tags, "external/cwe/"+strings.ToLower(r.ID))
				}
			}
			if f.AuditID >= "RG-04" && f.AuditID <= "RG-08" {
				tags = append(tags, "security")
			}
			rules[f.RuleID] = sarifRule{
				ID: f.RuleID, ShortDescription: sarifText{f.Title}, Help: sarifText{f.Recommendation},
				Properties: map[string]any{"tags": tags, "security-severity": securitySeverity[f.Severity], "precision": precision(f.Confidence)},
			}
		}
		res := sarifResult{
			RuleID: f.RuleID, Level: sarifLevel(f.Severity), Message: sarifText{f.Title},
			PartialFingerprints: map[string]string{"releaseGuard/v1": f.Fingerprint},
			Properties:          map[string]any{"id": f.ID, "audit": f.AuditID, "control": f.ControlID, "severity": f.Severity, "confidence": f.Confidence, "kind": f.Kind, "status": f.Status, "tools": toolsOf(f)},
		}
		if f.Location.Path != "" && !strings.Contains(f.Location.Path, "://") {
			loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: f.Location.Path, URIBaseID: "%SRCROOT%"}}}
			if f.Location.StartLine > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Location.StartLine, StartColumn: f.Location.Column}
			}
			res.Locations = []sarifLocation{loc}
		}
		results = append(results, res)
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	driver := sarifDriver{Name: "Release Guard", Version: run.GuardVersion, InformationURI: "https://github.com/midsonlajeanty/release-guard"}
	for _, id := range ids {
		driver.Rules = append(driver.Rules, rules[id])
	}
	if results == nil {
		results = []sarifResult{}
	}
	if driver.Rules == nil {
		driver.Rules = []sarifRule{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: driver}, Results: results,
			Invocations: []sarifInvocation{{ExecutionSuccessful: !run.Partial}},
			Properties:  map[string]any{"runId": run.RunID, "decision": run.Gate.Decision, "revision": run.Revision.String()},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func precision(c model.Confidence) string {
	return map[model.Confidence]string{model.ConfidenceHigh: "high", model.ConfidenceMedium: "medium", model.ConfidenceLow: "low"}[c]
}

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Name     string       `xml:"name,attr"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Errors   int          `xml:"errors,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Error     *junitMessage `xml:"error,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
}

type junitMessage struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

func JUnit(w io.Writer, run *model.AuditRun) error {
	doc := junitSuites{Name: "release-guard " + run.Project.Name}
	byControl := map[string][]model.Finding{}
	for _, f := range run.Findings {
		if f.Status.IsOpen() {
			byControl[f.ControlID] = append(byControl[f.ControlID], f)
		}
	}
	for _, a := range run.Audits {
		if !a.Selected {
			continue
		}
		s := junitSuite{Name: a.ID + " " + a.Name}
		for _, c := range a.Controls {
			tc := junitCase{Name: c.ID + " " + c.Title, ClassName: a.Slug}
			switch c.State {
			case model.StateFail:
				var lines []string
				for _, f := range byControl[c.ID] {
					lines = append(lines, fmt.Sprintf("[%s] %s %s at %s", f.Severity, f.ID, f.Title, location(f)))
				}
				tc.Failure = &junitMessage{Message: fmt.Sprintf("%d open finding(s)", c.Findings), Body: strings.Join(lines, "\n")}
				s.Failures++
			case model.StateError, model.StateInconclusive:
				tc.Error = &junitMessage{Message: string(c.State) + ": " + c.Reason}
				s.Errors++
			case model.StatePass, model.StateWarning:
			default:
				tc.Skipped = &junitMessage{Message: string(c.State) + ": " + c.Reason}
				s.Skipped++
			}
			s.Tests++
			s.Cases = append(s.Cases, tc)
		}
		doc.Tests += s.Tests
		doc.Failures += s.Failures
		doc.Errors += s.Errors
		doc.Skipped += s.Skipped
		doc.Suites = append(doc.Suites, s)
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
