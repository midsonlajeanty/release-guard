package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type pmdAdapter struct{}

func (pmdAdapter) Definition() Definition {
	return Definition{
		ID: "pmd", Name: "PMD", Kind: "external", Binary: "pmd", Homepage: "https://pmd.github.io",
		License: "BSD-4-Clause AND Apache-2.0", Capabilities: []string{"java-lint"}, Platforms: allPlatforms,
		Install: []string{"brew install pmd", "download pmd-dist from https://github.com/pmd/pmd/releases (needs Java)"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: fmt.Sprintf("Runs %d Java rules that point to likely bugs, chosen by ReleaseGuard; style rules and the project's own rulesets are not used. Reads source code only, without the project's libraries. NOPMD comments and @SuppressWarnings are honored.", len(pmdRules)),
	}
}

func (pmdAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if len(sourceFiles(p, ".java")) == 0 {
		return false, "no Java files"
	}
	return true, ""
}

const (
	pmdViolations  = 4
	pmdParseErrors = 5
	// ExecutorService is AutoCloseable too, but long-lived pools are meant to stay open.
	pmdResources = "java.io.Closeable,java.sql.Connection,java.sql.Statement,java.sql.ResultSet"
)

type pmdRule struct {
	category string
	severity model.Severity
	cwe      string
}

var pmdRules = map[string]pmdRule{
	"AvoidBranchingStatementAsLastInLoop":         {"errorprone", model.SeverityLow, ""},
	"AvoidDecimalLiteralsInBigDecimalConstructor": {"errorprone", model.SeverityMedium, ""},
	"BrokenNullCheck":                             {"errorprone", model.SeverityMedium, "CWE-476"},
	"ClassCastExceptionWithToArray":               {"errorprone", model.SeverityMedium, ""},
	"CloseResource":                               {"errorprone", model.SeverityLow, "CWE-772"},
	"ComparisonWithNaN":                           {"errorprone", model.SeverityMedium, ""},
	"DontUseFloatTypeForLoopIndices":              {"errorprone", model.SeverityLow, ""},
	"EqualsNull":                                  {"errorprone", model.SeverityMedium, "CWE-476"},
	"IdempotentOperations":                        {"errorprone", model.SeverityMedium, ""},
	"JumbledIncrementer":                          {"errorprone", model.SeverityMedium, ""},
	"MisplacedNullCheck":                          {"errorprone", model.SeverityMedium, "CWE-476"},
	"OverrideBothEqualsAndHashcode":               {"errorprone", model.SeverityMedium, "CWE-581"},
	"ReturnFromFinallyBlock":                      {"errorprone", model.SeverityMedium, "CWE-584"},
	"SuspiciousEqualsMethodName":                  {"errorprone", model.SeverityLow, ""},
	"SuspiciousHashcodeMethodName":                {"errorprone", model.SeverityLow, ""},
	"SuspiciousOctalEscape":                       {"errorprone", model.SeverityLow, ""},
	"UnconditionalIfStatement":                    {"errorprone", model.SeverityMedium, ""},
	"UnusedNullCheckInEquals":                     {"errorprone", model.SeverityLow, ""},
	"UseEqualsToCompareStrings":                   {"errorprone", model.SeverityMedium, "CWE-597"},
	"UnusedReturnValue":                           {"errorprone", model.SeverityLow, ""},
	"DontCallThreadRun":                           {"multithreading", model.SeverityMedium, "CWE-572"},
	"DoubleCheckedLocking":                        {"multithreading", model.SeverityMedium, "CWE-609"},
	"NonThreadSafeSingleton":                      {"multithreading", model.SeverityLow, "CWE-362"},
	"UnsynchronizedStaticFormatter":               {"multithreading", model.SeverityMedium, "CWE-362"},
	"HardCodedCryptoKey":                          {"security", model.SeverityHigh, "CWE-321"},
	"InsecureCryptoIv":                            {"security", model.SeverityMedium, "CWE-329"},
}

func pmdRuleset() string {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\"?>\n<ruleset name=\"releaseguard\" xmlns=\"http://pmd.sourceforge.net/ruleset/2.0.0\">\n<description>Likely bugs</description>\n")
	for _, name := range slices.Sorted(maps.Keys(pmdRules)) {
		properties := ""
		if name == "CloseResource" {
			properties = "<properties><property name=\"types\" value=\"" + pmdResources + "\"/></properties>"
		}
		fmt.Fprintf(&b, "<rule ref=\"category/java/%s.xml/%s\">%s</rule>\n", pmdRules[name].category, name, properties)
	}
	b.WriteString("</ruleset>\n")
	return b.String()
}

const pmdListSeparators = ",\n\r"

func (pmdAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	rules, list := filepath.Join(rc.TempDir, "pmd.xml"), filepath.Join(rc.TempDir, "pmd-files.txt")
	if err := os.WriteFile(rules, []byte(pmdRuleset()), 0o600); err != nil {
		return Output{}, err
	}
	if strings.ContainsAny(rc.Root, pmdListSeparators) {
		return Output{Status: model.ExecNoInput, Reason: "PMD splits file list entries on commas: move the project to a path without a comma"}, nil
	}
	var checked []string
	skipped := Output{}
	for _, f := range sourceFiles(rc.Profile, ".java") {
		if strings.ContainsAny(f, pmdListSeparators) {
			skipped.unanalyzed(f, 0, "PMD splits file list entries on commas")
			continue
		}
		checked = append(checked, f)
	}
	if len(checked) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no Java file PMD can read from a file list"}, nil
	}
	if err := os.WriteFile(list, []byte(strings.Join(abs(rc.Root, checked), "\n")+"\n"), 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.TempDir, nil, "check", "--format", "json", "--rulesets", rules, "--file-list", list, "--no-cache", "--no-progress")
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	out.Unanalyzed = append(out.Unanalyzed, skipped.Unanalyzed...)
	var doc struct {
		Version string `json:"pmdVersion"`
		Files   []struct {
			Name       string `json:"filename"`
			Violations []struct {
				Line        int    `json:"beginline"`
				EndLine     int    `json:"endline"`
				Column      int    `json:"begincolumn"`
				Description string `json:"description"`
				Rule        string `json:"rule"`
				URL         string `json:"externalInfoUrl"`
			} `json:"violations"`
		} `json:"files"`
		ProcessingErrors []struct {
			Name    string `json:"filename"`
			Message string `json:"message"`
		} `json:"processingErrors"`
		ConfigurationErrors []struct {
			Rule    string `json:"rule"`
			Message string `json:"message"`
		} `json:"configurationErrors"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || doc.Version == "" || (out.ExitCode != 0 && out.ExitCode != pmdViolations && out.ExitCode != pmdParseErrors) {
		return failed(out, fmt.Sprintf("pmd exited with %d: %s", out.ExitCode, out.Reason))
	}
	if len(doc.ConfigurationErrors) > 0 {
		return failed(out, "pmd could not load rule "+doc.ConfigurationErrors[0].Rule+": "+doc.ConfigurationErrors[0].Message)
	}
	for _, e := range doc.ProcessingErrors {
		reason := firstLine(e.Message)
		if strings.HasPrefix(reason, "ParseException") {
			reason = "syntax error"
		}
		out.unanalyzed(Rel(rc.Root, e.Name), 0, reason)
	}
	for _, f := range doc.Files {
		for _, v := range f.Violations {
			rule := pmdRules[v.Rule]
			finding := RawFinding{
				RuleID: "pmd." + v.Rule, Title: strings.TrimSpace(firstLine(v.Description)), Description: strings.TrimSpace(v.Description),
				Severity: rule.severity, Confidence: model.ConfidenceMedium, Kind: model.KindDetected,
				Path: Rel(rc.Root, f.Name), Line: v.Line, EndLine: v.EndLine, Column: v.Column, ControlID: "RG-02.C16", Recommendation: "See " + v.URL,
			}
			if rule.cwe != "" {
				finding.CWE, finding.References = []string{rule.cwe}, cweRefs([]string{rule.cwe})
			}
			if rule.category == "security" {
				finding.ControlID, finding.Related = "RG-05.C2", []string{"RG-02.C16"}
			}
			out.Findings = append(out.Findings, finding)
		}
	}
	return out, nil
}
