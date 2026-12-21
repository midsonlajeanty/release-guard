package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/config"
	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/pentest"
	"github.com/midsonlajeanty/releaseguard/internal/policy"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
	"github.com/midsonlajeanty/releaseguard/internal/version"
)

func mustCatalog() *catalog.Catalog { return catalog.MustLoad() }

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func root(g *globals) (string, error) {
	r, err := filepath.Abs(g.dir)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(r)
	if err != nil {
		return "", usageErr("project directory: %v", err)
	}
	if !fi.IsDir() {
		return "", usageErr("%s is not a directory", r)
	}
	return r, nil
}

func cmdVersion(_ context.Context, a *App, _ *globals, args []string) error {
	fs := newFlags("version")
	format := fs.String("format", "terminal", "terminal or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	info := map[string]string{"version": version.Version, "commit": version.Commit, "date": version.Date, "go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH, "schema": model.SchemaVersion}
	if *format == "json" {
		return writeJSON(a.Stdout, info)
	}
	fmt.Fprintf(a.Stdout, "releaseguard %s (%s, %s, schema %s)\n", version.Version, info["platform"], info["go"], model.SchemaVersion)
	return nil
}

func cmdInit(_ context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("init")
	profile := fs.String("profile", "standard", "initial profile")
	force := fs.Bool("force", false, "overwrite an existing configuration")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if _, ok := policy.Get(*profile); !ok {
		return usageErr("unknown profile %q (valid: %s)", *profile, strings.Join(policy.Names(), ", "))
	}
	r, err := root(g)
	if err != nil {
		return err
	}
	target := filepath.Join(r, config.FileName)
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() {
			return usageErr("%s is not a regular file; remove it first", target)
		}
		if !*force {
			return usageErr("%s already exists (use --force to overwrite)", target)
		}
	}
	content := fmt.Sprintf(config.Template, yamlString(filepath.Base(r)))
	content = strings.Replace(content, "profile: standard", "profile: "+*profile, 1)
	if _, err := config.Parse([]byte(content)); err != nil {
		return fmt.Errorf("generated configuration is invalid: %w", err)
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil { //nolint:gosec // project configuration meant to be committed
		return err
	}
	fmt.Fprintf(a.Stdout, "Created %s\n\nNext steps:\n  releaseguard doctor     check that the scanners are installed\n  releaseguard plan       preview the audit plan\n  releaseguard audit      run the audits\n", target)
	return nil
}

func yamlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func cmdDiscover(_ context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("discover")
	format := fs.String("format", "terminal", "terminal or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	r, err := root(g)
	if err != nil {
		return err
	}
	cfg, err := config.Load(r, g.config)
	if err != nil {
		return err
	}
	p, err := discovery.Discover(r, discovery.Options{Exclude: cfg.Exclude})
	if err != nil {
		return err
	}
	if *format == "json" {
		return writeJSON(a.Stdout, p)
	}
	w := a.Stdout
	fmt.Fprintf(w, "Project %s (%s)\n\n", p.Name, p.Root)
	var langs []string
	for _, l := range p.Languages {
		langs = append(langs, fmt.Sprintf("%s %d", l.Name, l.Files))
	}
	fmt.Fprintf(w, "Languages       %s\n", orDash(strings.Join(langs, ", ")))
	fmt.Fprintf(w, "Source / tests  %d / %d files\n", p.SourceFiles, p.TestFiles)
	fmt.Fprintf(w, "Infrastructure  %s\n", orDash(strings.Join(p.Infrastructure, ", ")))
	fmt.Fprintf(w, "CI              %s\n", orDash(strings.Join(p.CI, ", ")))
	fmt.Fprintf(w, "APIs            %s\n", orDash(strings.Join(p.APIs, ", ")))
	fmt.Fprintf(w, "Data            %s\n", orDash(strings.Join(p.Databases, ", ")))
	fmt.Fprintf(w, "Test frameworks %s\n", orDash(strings.Join(p.TestFrameworks, ", ")))
	fmt.Fprintf(w, "Sensitive       %s\n", orDash(strings.Join(p.Sensitive, ", ")))
	fmt.Fprintf(w, "Monorepo        %v\n", p.Monorepo)
	fmt.Fprintf(w, "Traits          %s\n", strings.Join(p.Traits, ", "))
	if len(p.Components) > 0 {
		fmt.Fprintln(w, "\nComponents")
		for _, c := range p.Components {
			lock := "no lockfile"
			if len(c.Lockfiles) > 0 {
				lock = strings.Join(c.Lockfiles, ", ")
			}
			fmt.Fprintf(w, "  %-34s %-10s %-10s %-28s %s\n", c.Manifest, c.Ecosystem, c.PackageManager, truncate(orDash(strings.Join(c.Frameworks, ", ")), 28), lock)
		}
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

type auditFlags struct {
	profile     string
	format      string
	reports     string
	out         string
	allowExec   bool
	mutation    bool
	release     tools.ReleaseFiles
	githubRepo  string
	private     bool
	coverage    multiFlag
	image       string
	fuzzAPI     bool
	browser     bool
	crawl       bool
	loadTest    bool
	authEnv     string
	targets     multiFlag
	yes         bool
	concurrency int
	timeout     time.Duration
	baseline    string
	gate        bool
	strict      bool
	all         bool
	dryRun      bool
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func (f *auditFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&f.profile, "profile", "", "policy profile: quick, standard, comprehensive, production, high-assurance, custom")
	fs.StringVar(&f.format, "format", "terminal", "stdout format: terminal, json, md")
	fs.StringVar(&f.reports, "report", "", "report files to write, comma separated (md,json,html,sarif,junit); default from config or md,json,html")
	fs.StringVar(&f.out, "out", "", "directory for report files (default: the run directory under .releaseguard/runs)")
	fs.BoolVar(&f.allowExec, "allow-exec", false, "allow running project code: its test command, and tools that load or build it (PHPStan, Clippy, cargo-deny, Knip, ESLint, Import Linter, Deptrac, Psalm, PHP_CodeSniffer, Playwright, Django checks, the mypy of the project, tsc, .NET builds, Laravel caches)")
	fs.BoolVar(&f.mutation, "mutation-tests", false, "with --allow-exec, also change the code in a temporary copy and check that the tests notice (cargo-mutants, Stryker, PIT, mutmut); can take 30 minutes per tool")
	fs.StringVar(&f.image, "image", "", "name of a container image built on this machine: check the packages of its system for known vulnerabilities (Trivy); never pulled")
	fs.Var(&f.coverage, "coverage", "coverage report written by the tests: Cobertura, LCOV, JaCoCo XML or Go cover profile (repeatable)")
	fs.BoolVar(&f.private, "private", false, "audit as a private project: skip open-source collaboration checks (branch protection and code review on GitHub, LICENSE, SECURITY.md)")
	fs.StringVar(&f.githubRepo, "github-repo", "", "OWNER/NAME: also check its branch protection, reviews and signed releases on GitHub (Scorecard); needs a read-only token in GITHUB_AUTH_TOKEN")
	fs.StringVar(&f.release.Dir, "release-files", "", "folder with the files to publish: check their Sigstore signatures (Cosign); needs --signer")
	fs.StringVar(&f.release.Signer, "signer", "", "with --release-files, who must have signed: an email address or the URL of a CI workflow; * matches any text")
	fs.StringVar(&f.release.Issuer, "signer-issuer", "", "with --signer, the service that vouches for the signer; known for GitHub and GitLab workflows")
	fs.Var(&f.targets, "target", "authorize active testing against this URL (repeatable; local, private or user-authorized hosts only)")
	fs.BoolVar(&f.fuzzAPI, "fuzz-api", false, "with --target, also send generated GET requests that follow the OpenAPI document (Schemathesis)")
	fs.BoolVar(&f.browser, "browser", false, "with --target, also open the page in a headless browser, which runs its scripts (Lighthouse)")
	fs.BoolVar(&f.crawl, "crawl", false, "with --target, also follow the links of the site and check each answer, without attacks (OWASP ZAP)")
	fs.BoolVar(&f.loadTest, "load-test", false, fmt.Sprintf("with --target, also send %d requests per second to that URL for %d seconds (k6)", pentest.LoadRate, pentest.LoadSeconds))
	fs.StringVar(&f.authEnv, "auth-header-env", "", "with --target, name of an environment variable holding 'Authorization: ...' or 'Cookie: ...'; every request to the target carries it, so the tests run as that account")
	fs.BoolVar(&f.yes, "yes", false, "confirm active testing without an interactive prompt")
	fs.IntVar(&f.concurrency, "concurrency", 4, "tools run in parallel")
	fs.DurationVar(&f.timeout, "timeout", 0, "per-tool timeout override (for example 5m)")
	fs.StringVar(&f.baseline, "baseline", "", "run id or run.json to compare with; marks new findings")
	fs.BoolVar(&f.gate, "gate", false, "exit with the release decision code")
	fs.BoolVar(&f.strict, "strict", false, "with --gate, READY_WITH_CONDITIONS exits 5")
	fs.BoolVar(&f.all, "all", false, "request every applicable audit, subject to authorization")
	fs.BoolVar(&f.dryRun, "dry-run", false, "print the plan without running anything")
}
