package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

var swiftlintRules = []string{
	"force_cast", "force_try", "unowned_variable_capture", "duplicate_enum_cases", "duplicate_conditions", "duplicated_key_in_dictionary_literal",
	"identical_operands", "unused_setter_value", "discarded_notification_center_observer", "notification_center_detachment", "weak_delegate",
	"class_delegate_protocol", "unhandled_throwing_task", "valid_ibinspectable",
}

type swiftlintAdapter struct{}

func (swiftlintAdapter) Definition() Definition {
	return Definition{
		ID: "swiftlint", Name: "SwiftLint", Kind: "external", Binary: "swiftlint", Homepage: "https://realm.github.io/SwiftLint",
		License: "MIT", Capabilities: []string{"swift-lint"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install swiftlint", "brew install swiftlint"}, Network: "none",
		Risk: RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Runs only rules that point at likely crashes and bugs (force casts, force try, duplicate cases, identical operands, retain cycles), with settings of Release Guard: the .swiftlint.yml files of the project are ignored, as they can fetch remote settings. Style is not checked. SwiftLint does not report files it cannot parse.",
	}
}

func (swiftlintAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupSwift, "no Swift files")
}

func (swiftlintAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	var settings strings.Builder
	settings.WriteString("only_rules:\n")
	for _, r := range swiftlintRules {
		settings.WriteString("  - " + r + "\n")
	}
	settings.WriteString("excluded:\n")
	for _, d := range sortedIgnored() {
		fmt.Fprintf(&settings, "  - %q\n", filepath.Join(rc.Root, "**", d))
	}
	for _, e := range rc.Exclude {
		fmt.Fprintf(&settings, "  - %q\n", filepath.Join(rc.Root, filepath.FromSlash(strings.TrimSuffix(e, "/"))))
	}
	config := filepath.Join(rc.TempDir, "swiftlint.yml")
	if err := os.WriteFile(config, []byte(settings.String()), 0o600); err != nil {
		return Output{}, err
	}
	out, err := run(ctx, rc, rc.Root, nil, "lint", "--config", config, "--reporter", "json", "--no-cache", "--quiet", rc.Root)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var violations []struct {
		File     string `json:"file"`
		Line     int    `json:"line"`
		Column   int    `json:"character"`
		Reason   string `json:"reason"`
		Rule     string `json:"rule_id"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(out.Raw, &violations); err != nil || out.ExitCode > 2 {
		return failed(out, fmt.Sprintf("swiftlint exited with %d: %s", out.ExitCode, lastText(string(out.Stderr))))
	}
	for _, v := range violations {
		severity := model.SeverityLow
		if v.Severity == "Error" {
			severity = model.SeverityMedium
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "swiftlint." + v.Rule, Title: firstSentence(v.Reason), Description: v.Reason, Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: Rel(rc.Root, v.File), Line: v.Line, Column: v.Column, ControlID: "RG-02.C28",
			Recommendation: "See https://realm.github.io/SwiftLint/" + v.Rule + ".html",
		})
	}
	return out, nil
}
