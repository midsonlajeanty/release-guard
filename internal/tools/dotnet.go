package tools

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

var dotnetMissingSDK = regexp.MustCompile(`Requested SDK version: (\S+)`)

var dotnetMessage = regexp.MustCompile(`(?m)^(.+?)\((\d+),(\d+)\): (warning|error) ([A-Z]+\d+): (.+?)(?: \(https?://[^ )]+\))? \[[^\]]+\]$`)

type dotnetAdapter struct{}

func (dotnetAdapter) Definition() Definition {
	return Definition{
		ID: "dotnet", Name: ".NET build analyzers (project version)", Kind: "external", Binary: "dotnet", Homepage: "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/overview",
		License: "MIT", Capabilities: []string{"dotnet-analysis"}, Platforms: allPlatforms,
		Install: []string{"install the .NET SDK the project targets"}, Network: "NuGet restores the packages of the project when network=metadata",
		Risk: RiskExecProject, Timeout: 20 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: builds a temporary copy of each project with MSBuild, which runs the targets of the project. Reports the compiler warnings and the analyzers the project enables, plus all security rules. No build server is left running.",
	}
}

func (dotnetAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupDotnet, "no .NET project file")
}

func (dotnetAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	dir := filepath.Join(rc.TempDir, "copy")
	if err := copyProject(ctx, rc.Root, dir, "bin", "obj"); err != nil {
		return Output{}, err
	}
	env := map[string]string{"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "DOTNET_CLI_USE_MSBUILD_SERVER": "0", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1"}
	combined := Output{Status: model.ExecOK}
	seen := map[string]bool{}
	built := 0
	for _, project := range rc.Profile.FilesOf(discovery.GroupDotnet) {
		if isIgnoredPath(project) {
			continue
		}
		args := []string{"build", filepath.Join(dir, filepath.FromSlash(project)), "-nologo", "-nodeReuse:false", "-clp:NoSummary", "-p:UseSharedCompilation=false",
			"-p:AnalysisModeSecurity=All", "-p:TreatWarningsAsErrors=false", "-p:RunAnalyzersDuringBuild=true"}
		if rc.Offline() {
			args = append(args, "-p:RestoreIgnoreFailedSources=true")
		}
		out, err := run(ctx, rc, dir, env, args...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if m := dotnetMissingSDK.FindStringSubmatch(string(out.Stderr)); m != nil {
			return failed(out, "the project requires the .NET SDK "+m[1]+" (global.json), which is not installed")
		}
		combined.Command = out.Command
		text := strings.ReplaceAll(string(out.Raw), dir+string(filepath.Separator), "")
		combined.Raw = append(combined.Raw, text...)
		messages := dotnetMessage.FindAllStringSubmatch(text, -1)
		failed := out.ExitCode != 0
		for _, m := range messages {
			rel := filepath.ToSlash(m[1])
			if filepath.IsAbs(m[1]) || strings.HasPrefix(rel, "../") || isIgnoredPath(rel) {
				continue
			}
			line, _ := strconv.Atoi(m[2])
			column, _ := strconv.Atoi(m[3])
			key := rel + ":" + m[2] + ":" + m[3] + ":" + m[5]
			if seen[key] {
				continue
			}
			seen[key] = true
			if m[4] == "error" {
				combined.unanalyzed(rel, line, m[5]+": "+m[6])
				continue
			}
			severity := model.SeverityLow
			if strings.HasPrefix(m[5], "CA5") || strings.HasPrefix(m[5], "CA2100") || strings.HasPrefix(m[5], "CA3") {
				severity = model.SeverityMedium
			}
			combined.Findings = append(combined.Findings, RawFinding{
				RuleID: "dotnet." + m[5], Title: firstSentence(m[6]), Description: m[6], Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: line, Column: column, ControlID: "RG-02.C27", Recommendation: fmt.Sprintf("See https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/%s", strings.ToLower(m[5])),
			})
		}
		if failed {
			combined.unanalyzed(project, 0, "the build failed: "+dotnetError(text+"\n"+string(out.Stderr)))
			continue
		}
		built++
	}
	return combined.unlessAllFailed(built > 0), nil
}

func dotnetError(text string) string {
	for _, m := range dotnetMessage.FindAllStringSubmatch(text, -1) {
		if m[4] == "error" {
			return m[5] + ": " + m[6]
		}
	}
	return lastText(text)
}
