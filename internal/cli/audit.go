package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/config"
	"github.com/midsonlajeanty/release-guard/internal/engine"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/pentest"
	"github.com/midsonlajeanty/release-guard/internal/policy"
	"github.com/midsonlajeanty/release-guard/internal/report"
	"github.com/midsonlajeanty/release-guard/internal/toolman"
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
	perms := model.Permissions{Network: model.NetworkMetadata, ExecProject: f.allowExec}
	if user.Network == model.NetworkOff || g.offline {
		perms.Network = model.NetworkOff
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
			fmt.Fprintf(a.Stderr, "Active testing will send requests to: %s\nOnly GET, HEAD and OPTIONS are used, with a request budget. Type 'yes' to confirm: ", strings.Join(f.targets, ", "))
			line, _ := bufio.NewReader(a.Stdin).ReadString('\n')
			if strings.TrimSpace(strings.ToLower(line)) != "yes" {
				return engine.Options{}, usageErr("active testing not confirmed")
			}
		}
		perms.ActiveTesting, perms.ActiveTargets = true, f.targets
	}
	if f.all {
		selection = nil
	}
	managed, _ := toolman.BinDir()
	opts := engine.Options{
		Root: r, ConfigPath: g.config, Profile: f.profile, Selection: selection, Permissions: perms,
		Concurrency: f.concurrency, Timeout: f.timeout, Baseline: f.baseline, ManagedDirs: []string{managed},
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
	if !g.quiet {
		fmt.Fprintf(a.Stderr, "Auditing %s with the %s policy\n", plan.Project.Name, plan.Policy.Name)
	}
	run, err := engine.Execute(ctx, plan)
	if err != nil {
		return err
	}
	files, err := writeReports(plan, run, f)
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

func writeReports(plan *engine.Plan, run *model.AuditRun, f *auditFlags) ([]string, error) {
	formats := plan.Config.Reports.Formats
	if f.reports != "" {
		formats = strings.Split(f.reports, ",")
	}
	if len(formats) == 0 {
		formats = []string{"md", "json", "html"}
	}
	dir := engine.Store{Root: plan.Root}.RunDir(run.RunID)
	targets := []string{dir}
	out := f.out
	if out == "" {
		out = plan.Config.Reports.Output
	}
	if out != "" {
		if !filepath.IsAbs(out) {
			out = filepath.Join(plan.Root, out)
		}
		if err := os.MkdirAll(out, 0o750); err != nil {
			return nil, err
		}
		targets = append(targets, out)
	}
	var written []string
	for _, format := range formats {
		format = strings.TrimSpace(format)
		ext, ok := report.Extension(format)
		if !ok || format == "terminal" {
			return nil, usageErr("unknown report format %q", format)
		}
		for _, d := range targets {
			p := filepath.Join(d, "release-guard-report."+ext)
			fh, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, err
			}
			err = report.Write(fh, run, format, false)
			if cerr := fh.Close(); err == nil {
				err = cerr
			}
			if err != nil {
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

func cmdGate(_ context.Context, a *App, g *globals, args []string) error {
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
	if *profile != "" {
		cfg, err := config.Load(r, g.config)
		if err != nil {
			return err
		}
		eff, err := policy.Resolve(*profile, cfg)
		if err != nil {
			return usageErr("%v", err)
		}
		for i := range run.Audits {
			run.Audits[i].Mandatory = run.Audits[i].Selected && eff.IsMandatory(run.Audits[i].Slug)
		}
		run.Profile = eff.Name
		run.Gate = policy.Evaluate(run, eff, time.Now().UTC())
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
