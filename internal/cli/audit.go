package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/config"
	"github.com/midsonlajeanty/releaseguard/internal/engine"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/pentest"
	"github.com/midsonlajeanty/releaseguard/internal/policy"
	"github.com/midsonlajeanty/releaseguard/internal/report"
	"github.com/midsonlajeanty/releaseguard/internal/toolman"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
)

func (a *App) options(ctx context.Context, g *globals, f *auditFlags, selection []string) (engine.Options, error) {
	r, err := root(g)
	if err != nil {
		return engine.Options{}, err
	}
	user, err := config.LoadUser()
	if err != nil {
		return engine.Options{}, err
	}
	perms := model.Permissions{Network: model.NetworkMetadata, ExecProject: f.allowExec, MutationTests: f.mutation}
	if user.Network == model.NetworkOff || g.offline {
		perms.Network = model.NetworkOff
	}
	if f.mutation && !f.allowExec {
		return engine.Options{}, usageErr("--mutation-tests needs --allow-exec: it runs the tests of the project many times")
	}
	if err := tools.CheckGitHubRepo(f.githubRepo, perms.Network == model.NetworkOff); err != nil {
		return engine.Options{}, usageErr("%v", err)
	}
	if err := tools.CheckImage(f.image); err != nil {
		return engine.Options{}, usageErr("%v", err)
	}
	var reports []string
	for _, c := range f.coverage {
		abs, err := filepath.Abs(c)
		if info, statErr := os.Stat(abs); err != nil || statErr != nil || !info.Mode().IsRegular() {
			return engine.Options{}, usageErr("--coverage %s: not a readable file", c)
		}
		reports = append(reports, abs)
	}
	release, err := f.release.Checked()
	if err != nil {
		return engine.Options{}, usageErr("%v", err)
	}
	if f.fuzzAPI && len(f.targets) == 0 {
		return engine.Options{}, usageErr("--fuzz-api needs --target with the base URL of the API")
	}
	if f.browser && len(f.targets) == 0 {
		return engine.Options{}, usageErr("--browser needs --target with the URL of the page")
	}
	if f.crawl && len(f.targets) == 0 {
		return engine.Options{}, usageErr("--crawl needs --target with the URL of the site")
	}
	if f.loadTest && len(f.targets) == 0 {
		return engine.Options{}, usageErr("--load-test needs --target with the URL of the page")
	}
	if f.authEnv != "" && len(f.targets) == 0 {
		return engine.Options{}, usageErr("--auth-header-env needs --target with the URL of a test environment")
	}
	if _, err := pentest.AuthHeader(f.authEnv); err != nil {
		return engine.Options{}, usageErr("--auth-header-env: %v", err)
	}
	if len(f.targets) > 0 {
		for _, t := range f.targets {
			if _, err := pentest.Validate(ctx, t, user.TargetAuthorized, nil); err != nil {
				return engine.Options{}, usageErr("target %s refused: %v", t, err)
			}
		}
		if !f.yes {
			if g.ci || !isTerminal(a.Stdin) {
				return engine.Options{}, usageErr("active testing needs confirmation: pass --yes in non-interactive runs")
			}
			fmt.Fprintf(a.Stderr, "Active testing will send requests to: %s\nOnly GET, HEAD and OPTIONS are used, with a request budget.\n", strings.Join(f.targets, ", "))
			if f.fuzzAPI {
				fmt.Fprintf(a.Stderr, "API fuzzing will send up to %d generated GET requests to each target. Use a test environment.\n", pentest.FuzzMaxRequests)
			}
			if f.browser {
				fmt.Fprintln(a.Stderr, "Each target will also be opened in a headless browser that runs the scripts of the page. On https targets, these scripts can send any request to the target.")
			}
			if f.crawl {
				fmt.Fprintf(a.Stderr, "The links of each target will also be followed, up to %d GET requests. A link that deletes or changes data will be followed too. Use a test environment.\n", pentest.CrawlMaxRequests)
			}
			if f.loadTest {
				fmt.Fprintf(a.Stderr, "Each target will also get %d GET requests per second for %d seconds. Do not use a service that other people depend on.\n", pentest.LoadRate, pentest.LoadSeconds)
			}
			if f.authEnv != "" {
				fmt.Fprintf(a.Stderr, "Every request to the targets will carry the login header in $%s, so the tests act as that account and links that change data change them for it. Use a test account on a test environment.\n", f.authEnv)
			}
			fmt.Fprint(a.Stderr, "Type 'yes' to confirm: ")
			line, _ := bufio.NewReader(a.Stdin).ReadString('\n')
			if strings.TrimSpace(strings.ToLower(line)) != "yes" {
				return engine.Options{}, usageErr("active testing not confirmed")
			}
		}
		perms.ActiveTesting, perms.ActiveTargets, perms.FuzzAPI, perms.Browser, perms.Crawl, perms.LoadTest = true, f.targets, f.fuzzAPI, f.browser, f.crawl, f.loadTest
		perms.AuthHeaderEnv = f.authEnv
	}
	if f.all {
		selection = nil
	}
	managed, _ := toolman.BinDir()
	opts := engine.Options{
		Root: r, ConfigPath: g.config, Profile: f.profile, Selection: selection, Permissions: perms,
		Concurrency: f.concurrency, Timeout: f.timeout, Baseline: f.baseline, ManagedDirs: []string{managed}, Release: release, GitHubRepo: f.githubRepo, Private: f.private, Coverage: reports, Image: f.image,
	}
	if !g.quiet {
		opts.Progress = func(e engine.Event) {
			if e.Kind == "done" || g.verbose {
				fmt.Fprintf(a.Stderr, "  %-18s %s\n", e.Tool, orDash(e.Message))
			}
		}
	}
	return opts, nil
}

func isTerminal(r any) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func cmdPlan(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("plan")
	f := &auditFlags{}
	f.bind(fs)
	selection, err := parse(fs, args)
	if err != nil {
		return err
	}
	opts, err := a.options(ctx, g, f, selection)
	if err != nil {
		return err
	}
	plan, err := engine.BuildPlan(ctx, opts)
	if err != nil {
		return err
	}
	if f.format == "json" {
		return writeJSON(a.Stdout, plan)
	}
	printPlan(a, plan)
	return nil
}

func printPlan(a *App, plan *engine.Plan) {
	w := a.Stdout
	fmt.Fprintf(w, "Plan for %s (policy %s, revision %s)\n\n", plan.Project.Name, plan.Policy.Name, plan.Revision.String())
	for _, pa := range plan.Audits {
		mark := " "
		if pa.Mandatory && pa.Selected {
			mark = "*"
		}
		state := "run"
		switch {
		case !pa.Selected:
			state = "skip"
		case !pa.Applicable:
			state = "n/a"
		}
		fmt.Fprintf(w, "%s %-6s %-40s %-5s %s\n", mark, pa.Audit.ID, pa.Audit.Name, state, pa.Reason)
		if !pa.Selected || !pa.Applicable {
			continue
		}
		for _, pc := range pa.Controls {
			s := "run with " + strings.Join(pc.Tools, ", ")
			if pc.State != "" {
				s = string(pc.State) + ": " + pc.Reason
			}
			fmt.Fprintf(w, "    %-9s %-58s %s\n", pc.Control.ID, truncate(pc.Control.Title, 58), s)
		}
	}
	fmt.Fprintln(w, "\nTools")
	for _, t := range plan.Tools {
		status := "ready " + t.Version
		if !t.Run {
			status = "MISSING, install: " + strings.Join(t.Definition.Install, " | ")
		}
		fmt.Fprintf(w, "  %-16s %s\n", t.ID, status)
	}
	fmt.Fprintf(w, "\n* mandatory under the %s policy. Network: %s. Project code execution: %v. Active testing: %v.\n", plan.Policy.Name, plan.Permissions.Network, plan.Permissions.ExecProject, plan.Permissions.ActiveTesting)
}

func cmdAudit(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("audit")
	f := &auditFlags{}
	f.bind(fs)
	selection, err := parse(fs, args)
	if err != nil {
		return err
	}
	opts, err := a.options(ctx, g, f, selection)
	if err != nil {
		return err
	}
	plan, err := engine.BuildPlan(ctx, opts)
	if err != nil {
		return err
	}
	if f.dryRun {
		printPlan(a, plan)
		return nil
	}
	out, err := reportDir(plan, f.out)
	if err != nil {
		return err
	}
	if !g.quiet {
		fmt.Fprintf(a.Stderr, "Auditing %s with the %s policy\n", plan.Project.Name, plan.Policy.Name)
	}
	run, err := engine.Execute(ctx, plan)
	if err != nil {
		return err
	}
	files, err := writeReports(plan, run, f, out)
	if err != nil {
		return err
	}
	switch f.format {
	case "json":
		if err := writeJSON(a.Stdout, run); err != nil {
			return err
		}
	case "md":
		if err := report.Markdown(a.Stdout, run); err != nil {
			return err
		}
	default:
		if err := report.Terminal(a.Stdout, run, color(g, a.Stdout)); err != nil {
			return err
		}
		if !g.quiet {
			fmt.Fprintln(a.Stdout, "\nReports:")
			for _, p := range files {
				fmt.Fprintf(a.Stdout, "  %s\n", p)
			}
		}
	}
	if f.gate || g.ci {
		return decisionExit(run.Gate.Decision, f.strict)
	}
	if run.Partial {
		return exitWith(ExitInterrupted)
	}
	return nil
}

// reportDir lets only the operator's --out leave the project: reports.output comes from the audited repository.
func reportDir(plan *engine.Plan, flag string) (string, error) {
	if flag != "" {
		if !filepath.IsAbs(flag) {
			flag = filepath.Join(plan.Root, flag)
		}
		return flag, os.MkdirAll(flag, 0o750)
	}
	out := plan.Config.Reports.Output
	if out == "" {
		return "", nil
	}
	if filepath.IsAbs(out) {
		rel, err := filepath.Rel(plan.Root, out)
		if err != nil {
			return "", fmt.Errorf("%w: reports.output: %w", config.ErrInvalid, err)
		}
		out = rel
	}
	project, err := os.OpenRoot(plan.Root)
	if err != nil {
		return "", err
	}
	defer project.Close()
	if err := project.MkdirAll(out, 0o750); err != nil {
		return "", fmt.Errorf("%w: reports.output must stay inside the project, use --out for another directory: %w", config.ErrInvalid, err)
	}
	if _, err := project.Stat(out); err != nil {
		return "", fmt.Errorf("%w: reports.output must stay inside the project, use --out for another directory: %w", config.ErrInvalid, err)
	}
	return filepath.Join(plan.Root, out), nil
}

func writeReports(plan *engine.Plan, run *model.AuditRun, f *auditFlags, out string) ([]string, error) {
	formats := plan.Config.Reports.Formats
	if f.reports != "" {
		formats = strings.Split(f.reports, ",")
	}
	if len(formats) == 0 {
		formats = []string{"md", "json", "html"}
	}
	dir := engine.Store{Root: plan.Root}.RunDir(run.RunID)
	targets := []string{dir}
	if out != "" {
		targets = append(targets, out)
	}
	var written []string
	for _, format := range formats {
		format = strings.TrimSpace(format)
		ext, ok := report.Extension(format)
		if !ok || format == "terminal" {
			return nil, usageErr("unknown report format %q", format)
		}
		var body bytes.Buffer
		if err := report.Write(&body, run, format, false); err != nil {
			return nil, err
		}
		for _, d := range targets {
			p := filepath.Join(d, "releaseguard-report."+ext)
			if err := engine.WriteFileAtomic(p, body.Bytes()); err != nil {
				return nil, err
			}
			if d == targets[len(targets)-1] {
				written = append(written, p)
			}
		}
	}
	return written, nil
}

func decisionExit(d model.Decision, strict bool) error {
	switch d {
	case model.DecisionBlocked:
		return exitWith(ExitBlocked)
	case model.DecisionInconclusive:
		return exitWith(ExitInconclusive)
	case model.DecisionReadyConditions:
		if strict {
			return exitWith(ExitConditions)
		}
	}
	return nil
}

func loadRun(g *globals, ref string) (*model.AuditRun, string, error) {
	r, err := root(g)
	if err != nil {
		return nil, "", err
	}
	run, err := engine.Store{Root: r}.Load(ref)
	return run, r, err
}

func cmdGate(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("gate")
	ref := fs.String("run", "latest", "run id or path to run.json")
	profile := fs.String("profile", "", "re-evaluate with this policy profile")
	strict := fs.Bool("strict", false, "READY_WITH_CONDITIONS exits 5")
	format := fs.String("format", "terminal", "terminal or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	run, r, err := loadRun(g, *ref)
	if err != nil {
		return err
	}
	if *ref == "latest" {
		if err := engine.CheckCurrent(ctx, r, run); err != nil {
			return err
		}
	}
	if *profile != "" {
		cfg, err := config.Load(r, g.config)
		if err != nil {
			return err
		}
		eff, err := policy.Resolve(*profile, cfg)
		if err != nil {
			return usageErr("%v", err)
		}
		policy.Reevaluate(run, eff, time.Now().UTC())
	}
	if *format == "json" {
		if err := writeJSON(a.Stdout, run.Gate); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(a.Stdout, "%s under the %s policy (run %s, revision %s)\n\n", strings.ReplaceAll(string(run.Gate.Decision), "_", " "), run.Gate.Policy, run.RunID, run.Revision.String())
		for _, reason := range run.Gate.Reasons {
			fmt.Fprintf(a.Stdout, "  %-22s %s\n", strings.ReplaceAll(string(reason.Outcome), "_", " "), reason.Message)
		}
		fmt.Fprintln(a.Stdout)
		for _, l := range run.Gate.Limits {
			fmt.Fprintf(a.Stdout, "  %s\n", l)
		}
	}
	return decisionExit(run.Gate.Decision, *strict)
}
