package tools

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

var (
	laravelException = regexp.MustCompile(`(?m)^\s+([A-Z][\w\\]*(?:Exception|Error))\s*\n\s*\n\s+(.+)$`)
	laravelView      = regexp.MustCompile(`/\*\*PATH (.+?) ENDPATH\*\*/`)
	phpLintError     = regexp.MustCompile(`(?:Parse|Fatal) error:\s+(.+?) in \S+ on line \d+`)
	laravelCaches    = []struct{ command, rule, known, advice string }{
		{"route:cache", "route-cache", "for serialization", "Give each route a unique name and make it cacheable, or php artisan optimize fails at deployment."},
		{"config:cache", "config-cache", "could not be serialized", "Keep closures and objects out of the config files, or php artisan optimize fails at deployment."},
		{"view:cache", "view-cache", "", "Fix the template, or php artisan optimize fails at deployment."},
	}
)

type laravelAdapter struct{}

func (laravelAdapter) Definition() Definition {
	return Definition{
		ID: "laravel", Name: "Laravel deployment caches (project version)", Kind: "external", Binary: "php", Homepage: "https://laravel.com/docs/deployment#optimization",
		License: "MIT", Capabilities: []string{"laravel-deployment"}, Platforms: allPlatforms,
		Install: []string{"install PHP, then run composer install in the project"}, Network: "whatever the service providers of the project do",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: boots the application in a temporary copy with its vendor directory and .env, and runs route:cache, config:cache and view:cache as php artisan optimize does at deployment, then checks the PHP syntax of each compiled template of the project. Reports duplicate route names, config values that cannot be cached and broken Blade templates.",
	}
}

func (laravelAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, discovery.GroupArtisan, "no artisan file of Laravel")
}

func (laravelAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	combined := Output{Status: model.ExecOK}
	ran := false
	for i, pkg := range configDirs(rc.Profile, discovery.GroupArtisan) {
		artisan := path.Join(pkg, "artisan")
		if _, err := os.Stat(filepath.Join(rc.Root, filepath.FromSlash(pkg), "vendor", "autoload.php")); err != nil {
			combined.unanalyzed(artisan, 0, "vendor/autoload.php is missing: run composer install first")
			continue
		}
		dir := filepath.Join(rc.TempDir, "copy", strings.Repeat("_", i))
		if err := copyProject(ctx, filepath.Join(rc.Root, filepath.FromSlash(pkg)), dir); err != nil {
			return Output{}, err
		}
		views := filepath.Join(rc.TempDir, "views", strings.Repeat("_", i))
		if err := os.MkdirAll(views, 0o700); err != nil {
			return Output{}, err
		}
		env := map[string]string{"VIEW_COMPILED_PATH": views}
		for _, cache := range laravelCaches {
			out, err := run(ctx, rc, dir, env, "artisan", cache.command, "--no-ansi", "--no-interaction")
			if err != nil || out.Status != model.ExecOK {
				return out, err
			}
			combined.Command = out.Command
			text := string(out.Raw) + "\n" + string(out.Stderr)
			combined.Raw = append(combined.Raw, text...)
			if out.ExitCode == 0 {
				ran = true
				continue
			}
			message := laravelError(text)
			if cache.known == "" || !strings.Contains(message, cache.known) {
				combined.unanalyzed(artisan, 0, cache.command+" failed: "+message)
				continue
			}
			ran = true
			combined.Findings = append(combined.Findings, laravelFinding(cache.rule, artisan, 0, cache.command+" fails: "+message, cache.advice))
		}
		lint, err := lintViews(ctx, rc, dir, pkg, views)
		if err != nil {
			return Output{}, err
		}
		combined.Findings = append(combined.Findings, lint...)
	}
	return combined.unlessAllFailed(ran), nil
}

func lintViews(ctx context.Context, rc RunContext, dir, pkg, views string) ([]RawFinding, error) {
	entries, err := os.ReadDir(views)
	if err != nil {
		return nil, err
	}
	var findings []RawFinding
	for _, e := range entries {
		compiled := filepath.Join(views, e.Name())
		data, err := os.ReadFile(compiled) //nolint:gosec // written by view:cache in the temporary directory
		if err != nil {
			return nil, err
		}
		source := laravelView.FindSubmatch(data)
		if source == nil {
			continue
		}
		rel, err := filepath.Rel(dir, string(source[1]))
		if err != nil || strings.HasPrefix(rel, "..") || isIgnoredPath(filepath.ToSlash(rel)) {
			continue
		}
		out, err := run(ctx, rc, dir, nil, "-l", compiled)
		if err != nil || out.Status != model.ExecOK {
			return nil, err
		}
		if m := phpLintError.FindStringSubmatch(string(out.Raw) + string(out.Stderr)); out.ExitCode != 0 && m != nil {
			findings = append(findings, laravelFinding("view-syntax", path.Join(pkg, filepath.ToSlash(rel)), 0, "the compiled Blade template is not valid PHP: "+m[1], laravelCaches[2].advice))
		}
	}
	return findings, nil
}

func laravelFinding(rule, file string, line int, message, advice string) RawFinding {
	return RawFinding{
		RuleID: "laravel." + rule, Title: firstSentence(message), Description: message, Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
		Path: path.Clean(file), Line: line, ControlID: "RG-16.C9", Recommendation: advice,
	}
}

func laravelError(text string) string {
	if m := laravelException.FindStringSubmatch(text); m != nil {
		return strings.TrimSpace(m[2])
	}
	return lastText(text)
}
