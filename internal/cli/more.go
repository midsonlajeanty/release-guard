package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/config"
	"github.com/midsonlajeanty/release-guard/internal/engine"
	"github.com/midsonlajeanty/release-guard/internal/execx"
	"github.com/midsonlajeanty/release-guard/internal/mcp"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/policy"
	"github.com/midsonlajeanty/release-guard/internal/remediation"
	"github.com/midsonlajeanty/release-guard/internal/report"
	"github.com/midsonlajeanty/release-guard/internal/toolman"
	"github.com/midsonlajeanty/release-guard/internal/tools"
	"github.com/midsonlajeanty/release-guard/internal/version"
)

func output(a *App, path string) (io.Writer, func() error, error) {
	if path == "" || path == "-" {
		return a.Stdout, func() error { return nil }, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}

func cmdReport(_ context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("report")
	ref := fs.String("run", "latest", "run id or path to run.json")
	format := fs.String("format", "md", "md, json, html, sarif, junit or terminal")
	out := fs.String("output", "", "write to this file instead of stdout")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	run, _, err := loadRun(g, *ref)
	if err != nil {
		return err
	}
	w, closeFn, err := output(a, *out)
	if err != nil {
		return err
	}
	if err := report.Write(w, run, *format, *out == "" && color(g, a.Stdout)); err != nil {
		_ = closeFn()
		return usageErr("%v", err)
	}
	return closeFn()
}

func cmdFindings(_ context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("findings")
	ref := fs.String("run", "latest", "run id or path to run.json")
	minSev := fs.String("severity", "info", "minimum severity")
	audit := fs.String("audit", "", "audit slug or id")
	status := fs.String("status", "", "status filter (open includes confirmed, needs_review, in_progress)")
	onlyNew := fs.Bool("new", false, "only findings absent from the baseline")
	format := fs.String("format", "terminal", "terminal or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	sev, ok := model.ParseSeverity(*minSev)
	if !ok {
		return usageErr("unknown severity %q", *minSev)
	}
	run, _, err := loadRun(g, *ref)
	if err != nil {
		return err
	}
	var list []model.Finding
	for _, f := range run.Findings {
		if f.Severity.Rank() < sev.Rank() {
			continue
		}
		if *audit != "" && f.Category != *audit && !strings.EqualFold(f.AuditID, *audit) {
			continue
		}
		if *status == "open" && !f.Status.IsOpen() || *status != "" && *status != "open" && string(f.Status) != *status {
			continue
		}
		if *onlyNew && (f.New == nil || !*f.New) {
			continue
		}
		list = append(list, f)
	}
	if *format == "json" {
		if list == nil {
			list = []model.Finding{}
		}
		return writeJSON(a.Stdout, list)
	}
	for _, f := range list {
		loc := f.Location.Path
		if f.Location.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Location.StartLine)
		}
		fmt.Fprintf(a.Stdout, "%-8s %s %-12s %-6s %s\n         %s  [%s, %s]\n", f.Severity, f.ID, f.Status, f.AuditID, f.Title, orDash(loc), f.Tool, f.Kind)
	}
	fmt.Fprintf(a.Stdout, "%d finding(s)\n", len(list))
	return nil
}

func cmdScore(_ context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("score")
	ref := fs.String("run", "latest", "run id or path to run.json")
	format := fs.String("format", "terminal", "terminal or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	run, _, err := loadRun(g, *ref)
	if err != nil {
		return err
	}
	if *format == "json" {
		return writeJSON(a.Stdout, run.Score)
	}
	s := run.Score
	fmt.Fprintf(a.Stdout, "Overall %s/100  quality %s  security %s  coverage %.0f%%  confidence %s\nResidual risk: %s\n\n", fmtScore(s.Overall), fmtScore(s.Quality), fmtScore(s.Security), s.Coverage*100, s.Confidence, s.ResidualRisk)
	for _, d := range s.Domains {
		fmt.Fprintf(a.Stdout, "  %-32s weight %3.0f%%  score %-4s audits with results %d/%d\n", d.Name, d.Weight, fmtScore(d.Score), d.Executed, len(d.Audits))
	}
	return nil
}

func fmtScore(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.0f", *v)
}

func cmdFixPlan(_ context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("fix-plan")
	ref := fs.String("run", "latest", "run id or path to run.json")
	format := fs.String("format", "md", "md or json")
	out := fs.String("output", "", "write to this file instead of stdout")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	run, _, err := loadRun(g, *ref)
	if err != nil {
		return err
	}
	plan := remediation.Build(run)
	w, closeFn, err := output(a, *out)
	if err != nil {
		return err
	}
	if *format == "json" {
		err = writeJSON(w, plan)
	} else {
		err = remediation.Markdown(w, plan)
	}
	if err != nil {
		_ = closeFn()
		return err
	}
	return closeFn()
}

func cmdVerify(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("verify")
	f := &auditFlags{}
	f.bind(fs)
	ref := fs.String("run", "latest", "baseline run to verify against")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	base, r, err := loadRun(g, *ref)
	if err != nil {
		return err
	}
	if f.profile == "" {
		f.profile = base.Profile
	}
	if base.Project.Has(model.TraitPrivate) != f.private {
		return usageErr("the baseline run was audited %s --private; verify with the same setting so open-source checks are compared alike", map[bool]string{true: "with", false: "without"}[base.Project.Has(model.TraitPrivate)])
	}
	opts, err := a.options(ctx, g, f, base.Selection)
	if err != nil {
		return err
	}
	opts.Baseline = base.RunID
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
	run, err := engine.Execute(ctx, plan)
	if err != nil {
		return err
	}
	if _, err := writeReports(plan, run, f, out); err != nil {
		return err
	}
	v := remediation.Verify(base, run)
	if err := remediation.SaveVerification(engine.Store{Root: r}.RunDir(run.RunID), v); err != nil {
		return err
	}
	if f.format == "json" {
		if err := writeJSON(a.Stdout, v); err != nil {
			return err
		}
	} else {
		remediation.PrintVerification(a.Stdout, v)
	}
	if v.StillOpen > 0 || v.NewBlocking > 0 {
		return exitWith(ExitBlocked)
	}
	if f.gate || g.ci {
		return decisionExit(run.Gate.Decision, f.strict)
	}
	return nil
}

func cmdRecord(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("record")
	positional, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return usageErr("record needs one review file, or - for stdin")
	}
	var data []byte
	if positional[0] == "-" {
		data, err = io.ReadAll(io.LimitReader(a.Stdin, 4<<20+1))
	} else {
		data, err = os.ReadFile(positional[0])
	}
	if err != nil {
		return err
	}
	review, err := engine.ParseReview(data)
	if err != nil {
		return usageErr("%v", err)
	}
	r, err := root(g)
	if err != nil {
		return err
	}
	rev := engine.Revision(ctx, r)
	if err := engine.RecordReview(r, review, rev); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Recorded review by %s for revision %s: %d control(s), %d finding(s). They apply to the next audit of this revision.\n", review.Reviewer, rev.String(), len(review.Controls), len(review.Findings))
	return nil
}

func cmdTools(ctx context.Context, a *App, g *globals, args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub, rest := args[0], args[1:]
	fs := newFlags("tools " + sub)
	format := fs.String("format", "terminal", "terminal, json or md")
	yes := fs.Bool("yes", false, "install without an interactive confirmation")
	names, err := parse(fs, rest)
	if err != nil {
		return err
	}
	mgr, err := toolman.New()
	if err != nil {
		return err
	}
	switch sub {
	case "list":
		return toolsList(ctx, a, mgr, *format)
	case "install", "update":
		if len(names) == 0 {
			for _, r := range toolman.Releases() {
				names = append(names, r.Tool)
			}
		}
		for _, n := range names {
			rel, ok := toolman.Find(n)
			if !ok {
				return usageErr("%s has no verified release in the catalog (available: %s)", n, strings.Join(releaseNames(), ", "))
			}
			asset, ok := rel.Assets[toolman.Platform()]
			if !ok {
				fmt.Fprintf(a.Stderr, "skip %s: no verified build for %s\n", n, toolman.Platform())
				continue
			}
			if !*yes {
				if g.ci || !isTerminal(a.Stdin) {
					return usageErr("pass --yes to install without a prompt")
				}
				fmt.Fprintf(a.Stderr, "Install %s %s (%s)\n  from %s\n  sha256 %s\n  into %s\nType 'yes' to confirm: ", n, rel.Version, rel.License, asset.URL, asset.SHA256, mgr.Dir)
				var answer string
				_, _ = fmt.Fscanln(a.Stdin, &answer)
				if strings.ToLower(answer) != "yes" {
					fmt.Fprintf(a.Stderr, "skip %s\n", n)
					continue
				}
			}
			inst, err := mgr.Install(ctx, n)
			if err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "installed %s %s (sha256 verified: %s)\n", inst.Tool, inst.Version, inst.SHA256[:16])
		}
		bin, _ := toolman.BinDir()
		fmt.Fprintf(a.Stdout, "Managed tools live in %s and are found automatically by release-guard.\n", bin)
		return nil
	case "update-db":
		return updateVulnDB(ctx, a, g)
	case "uninstall":
		if len(names) == 0 {
			return usageErr("name the tools to uninstall")
		}
		for _, n := range names {
			if err := mgr.Uninstall(n); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "removed %s\n", n)
		}
		return nil
	}
	return usageErr("unknown tools subcommand %q (list, install, update, update-db, uninstall)", sub)
}

func releaseNames() []string {
	var out []string
	for _, r := range toolman.Releases() {
		out = append(out, r.Tool)
	}
	return out
}

type toolRow struct {
	tools.Definition
	Installed     bool   `json:"installed"`
	Version       string `json:"installed_version,omitempty"`
	Path          string `json:"path,omitempty"`
	Managed       bool   `json:"managed"`
	VerifiedBuild string `json:"verified_build,omitempty"`
}

func toolsList(ctx context.Context, a *App, mgr *toolman.Manager, format string) error {
	bin, _ := toolman.BinDir()
	var rows []toolRow
	for _, ad := range engine.Registry().All() {
		def := ad.Definition()
		res := tools.Resolve(ctx, def, bin)
		row := toolRow{Definition: def, Installed: res.Found, Version: res.Version, Path: res.Path, Managed: res.Managed}
		if rel, ok := toolman.Find(def.ID); ok {
			row.VerifiedBuild = rel.Version
		}
		rows = append(rows, row)
	}
	switch format {
	case "json":
		return writeJSON(a.Stdout, struct {
			Adapters []toolRow           `json:"adapters"`
			Planned  []tools.PlannedTool `json:"planned"`
			Releases []toolman.Release   `json:"verified_releases"`
		}{rows, tools.Planned(), toolman.Releases()})
	case "md":
		return toolRegistryMarkdown(a.Stdout, rows)
	}
	fmt.Fprintf(a.Stdout, "%-18s %-8s %-13s %-10s %-24s %s\n", "TOOL", "KIND", "ADAPTER", "INSTALLED", "RISK", "INSTALL")
	for _, r := range rows {
		inst := "no"
		if r.Installed {
			inst = r.Version
			if r.Managed {
				inst += "*"
			}
		}
		hint := strings.Join(r.Install, " | ")
		if r.Kind == "native" {
			hint = "built in"
		}
		fmt.Fprintf(a.Stdout, "%-18s %-8s %-13s %-10s %-24s %s\n", r.ID, r.Kind, r.Status, inst, r.Risk, hint)
	}
	fmt.Fprintf(a.Stdout, "\n* managed by Release Guard (%s). %d further tools are planned: release-guard tools list --format md\n", bin, len(tools.Planned()))
	return nil
}

func toolRegistryMarkdown(w io.Writer, rows []toolRow) error {
	fmt.Fprintf(w, "# Tool registry\n\nGenerated by `release-guard tools list --format md` (Release Guard %s). Do not edit by hand.\n\n", version.Version)
	fmt.Fprintf(w, "Status values: **tested** (adapter implemented and exercised by automated tests against the real tool), **implemented** (adapter present, not yet covered by real-tool tests), **experimental**, **planned** (no adapter yet).\n\n")
	fmt.Fprintf(w, "## Adapters\n\n| Tool | Kind | Adapter | License | Risk | Network | Verified build | Capabilities |\n|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		vb := "-"
		if r.VerifiedBuild != "" {
			vb = r.VerifiedBuild + " (`tools install`)"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", r.Name, r.Kind, r.Status, r.License, r.Risk, r.Network, vb, strings.Join(r.Capabilities, ", "))
	}
	fmt.Fprintf(w, "\n### Adapter notes\n\n")
	for _, r := range rows {
		if r.Notes != "" {
			fmt.Fprintf(w, "- **%s**: %s\n", r.Name, r.Notes)
		}
	}
	fmt.Fprintf(w, "\n## Planned and evaluated tools\n\n| Tool | Area | Status | Requires | Notes |\n|---|---|---|---|---|\n")
	planned := tools.Planned()
	sort.Slice(planned, func(i, j int) bool {
		if planned[i].Area != planned[j].Area {
			return planned[i].Area < planned[j].Area
		}
		return planned[i].Name < planned[j].Name
	})
	for _, p := range planned {
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", p.Name, p.Area, p.Status, p.Requires, p.Notes)
	}
	return nil
}

func cmdPolicy(_ context.Context, a *App, g *globals, args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		for _, n := range policy.Names() {
			p, _ := policy.Get(n)
			fmt.Fprintf(a.Stdout, "%-15s %s\n", n, p.Description)
		}
		return nil
	case "show":
		if len(args) < 2 {
			return usageErr("policy show needs a profile name")
		}
		r, err := root(g)
		if err != nil {
			return err
		}
		cfg, err := config.Load(r, g.config)
		if err != nil {
			return err
		}
		eff, err := policy.Resolve(args[1], cfg)
		if err != nil {
			return usageErr("%v", err)
		}
		return writeJSON(a.Stdout, eff)
	case "validate":
		r, err := root(g)
		if err != nil {
			return err
		}
		p, err := config.Find(r, g.config)
		if err != nil {
			fmt.Fprintln(a.Stdout, "No release-guard.yaml: the standard profile and defaults apply.")
			return nil
		}
		cfg, err := config.Load(r, g.config)
		if err != nil {
			return err
		}
		eff, err := policy.Resolve("", cfg)
		if err != nil {
			return &exitError{code: ExitConfig, err: err}
		}
		fmt.Fprintf(a.Stdout, "%s is valid (profile %s, hash %s)\n", p, eff.Name, cfg.Hash)
		for _, rel := range eff.Relaxations {
			fmt.Fprintf(a.Stdout, "  warning: relaxes the profile: %s\n", rel)
		}
		return nil
	}
	return usageErr("unknown policy subcommand %q (list, show, validate)", args[0])
}

func cmdCatalog(_ context.Context, a *App, _ *globals, args []string) error {
	fs := newFlags("catalog")
	format := fs.String("format", "md", "md or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cat := mustCatalog()
	if *format == "json" {
		return writeJSON(a.Stdout, cat)
	}
	w := a.Stdout
	fmt.Fprintf(w, "# Audit catalog\n\nGenerated by `release-guard catalog` (Release Guard %s, catalog schema %s). Do not edit by hand: the source is `internal/catalog/data/audits.yaml`.\n\n", version.Version, cat.SchemaVersion)
	fmt.Fprintf(w, "Control methods: **tool** (external scanner), **native** (built-in deterministic check), **agent** (contextual review by an AI agent or a human, recorded with `release-guard record`), **manual** (human verification). A mapping to a standard is a traceability aid, not a certification.\n\n")
	fmt.Fprintf(w, "## Scoring domains\n\n| Domain | Weight |\n|---|---:|\n")
	for _, d := range cat.Domains {
		fmt.Fprintf(w, "| %s | %.0f%% |\n", d.Name, d.Weight)
	}
	for _, au := range cat.Audits {
		fmt.Fprintf(w, "\n## %s %s (`%s`)\n\n%s\n\n", au.ID, au.Name, au.Slug, au.Description)
		fmt.Fprintf(w, "- Domain: %s\n- Scope: %s\n- Execution risk: %s\n", au.Domain, au.Scope, au.ExecutionRisk)
		if len(au.AppliesWhen) > 0 {
			fmt.Fprintf(w, "- Applies when the project has: %s\n", strings.Join(au.AppliesWhen, ", "))
		}
		var refs []string
		for _, s := range au.Standards {
			r := s.Standard + " " + s.ID
			if s.Version != "" {
				r += " (" + s.Version + ")"
			}
			refs = append(refs, r)
		}
		if len(refs) > 0 {
			fmt.Fprintf(w, "- Standards: %s\n", strings.Join(refs, "; "))
		}
		fmt.Fprintf(w, "- Success: %s\n- Failure: %s\n- Remediation: %s\n\n", au.Success, au.Failure, au.Remediation)
		fmt.Fprintf(w, "| Control | Method | Tools | Applies when | Flags |\n|---|---|---|---|---|\n")
		for _, c := range au.Controls {
			var flags []string
			if c.Required {
				flags = append(flags, "required")
			}
			if c.Active {
				flags = append(flags, "active, needs authorization")
			}
			if c.ExecProject {
				flags = append(flags, "executes project code")
			}
			fmt.Fprintf(w, "| %s %s | %s | %s | %s | %s |\n", c.ID, c.Title, c.Method, orDash(strings.Join(c.Tools, ", ")), orDash(strings.Join(c.AppliesWhen, ", ")), orDash(strings.Join(flags, ", ")))
		}
	}
	return nil
}

func cmdSBOM(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("sbom")
	format := fs.String("format", "cyclonedx", "cyclonedx or spdx")
	out := fs.String("output", "", "write to this file instead of stdout")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	formats := map[string]string{"cyclonedx": "cyclonedx-1-5", "spdx": "spdx-2-3"}
	osvFormat, ok := formats[*format]
	if !ok {
		return usageErr("unknown SBOM format %q (cyclonedx or spdx)", *format)
	}
	r, err := root(g)
	if err != nil {
		return err
	}
	bin, _ := toolman.BinDir()
	path, found := execx.LookPath("osv-scanner", bin)
	if !found {
		return usageErr("osv-scanner is required: release-guard tools install osv-scanner")
	}
	args = []string{"scan", "source", "-r", "--format", osvFormat}
	if g.offline {
		args = append(args, "--offline")
	}
	res, err := execx.Run(ctx, execx.Command{Path: path, Args: append(args, r), Dir: r})
	if err != nil {
		return err
	}
	if res.ExitCode > 1 {
		return fmt.Errorf("osv-scanner exited with %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	w, closeFn, err := output(a, *out)
	if err != nil {
		return err
	}
	if _, err := w.Write(res.Stdout); err != nil {
		_ = closeFn()
		return err
	}
	return closeFn()
}

func cmdMCP(ctx context.Context, a *App, g *globals, args []string) error {
	r, err := root(g)
	if err != nil {
		return err
	}
	return mcp.Serve(ctx, a.Stdin, a.Stdout, mcp.Options{Root: r, Offline: g.offline})
}

func cmdDoctor(ctx context.Context, a *App, g *globals, args []string) error {
	fs := newFlags("doctor")
	format := fs.String("format", "terminal", "terminal or json")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	r, err := root(g)
	if err != nil {
		return err
	}
	type check struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}
	var checks []check
	add := func(name string, ok bool, detail string) { checks = append(checks, check{name, ok, detail}) }
	add("release-guard", true, fmt.Sprintf("%s on %s/%s", version.Version, runtime.GOOS, runtime.GOARCH))
	cfgErr := error(nil)
	if p, err := config.Find(r, g.config); err == nil {
		_, cfgErr = config.Load(r, g.config)
		add("configuration", cfgErr == nil, p+errSuffix(cfgErr))
	} else {
		add("configuration", true, "no release-guard.yaml, defaults apply (release-guard init to create one)")
	}
	user, err := config.LoadUser()
	add("user settings", err == nil, func() string {
		if err != nil {
			return err.Error()
		}
		return user.Path
	}())
	_, gitErr := exec.LookPath("git")
	add("git", gitErr == nil, "used to identify the audited revision")
	bin, _ := toolman.BinDir()
	missing := 0
	for _, ad := range engine.Registry().All() {
		def := ad.Definition()
		if def.Kind == "native" {
			continue
		}
		res := tools.Resolve(ctx, def, bin)
		detail := res.Version + " " + res.Path
		if !res.Found {
			missing++
			detail = "not installed: " + strings.Join(def.Install, " | ")
		}
		add("tool "+def.ID, res.Found, strings.TrimSpace(detail))
	}
	if *format == "json" {
		return writeJSON(a.Stdout, checks)
	}
	for _, c := range checks {
		mark := "ok  "
		if !c.OK {
			mark = "MISS"
		}
		fmt.Fprintf(a.Stdout, "[%s] %-24s %s\n", mark, c.Name, c.Detail)
	}
	fmt.Fprintf(a.Stdout, "\nTools directory: %s\n", filepath.Clean(bin))
	if missing > 0 {
		fmt.Fprintf(a.Stdout, "%d scanner(s) missing: their controls will be reported as NOT_EXECUTED, never as passed.\n", missing)
	}
	if cfgErr != nil {
		return &exitError{code: ExitConfig}
	}
	return nil
}

func errSuffix(err error) string {
	if err == nil {
		return " (valid)"
	}
	return ": " + err.Error()
}

func updateVulnDB(ctx context.Context, a *App, g *globals) error {
	if g.offline {
		return usageErr("update-db downloads vulnerability databases and cannot run with --offline")
	}
	r, err := root(g)
	if err != nil {
		return err
	}
	bin, _ := toolman.BinDir()
	path, found := execx.LookPath("osv-scanner", bin)
	if !found {
		return usageErr("osv-scanner is required: release-guard tools install osv-scanner")
	}
	dir := tools.OSVCacheDir()
	res, err := execx.Run(ctx, execx.Command{
		Path: path, Dir: r, Timeout: 30 * time.Minute,
		Args: []string{"scan", "source", "-r", "--offline-vulnerabilities", "--download-offline-databases", "--format", "json", r},
		Env:  map[string]string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": dir},
	})
	if err != nil {
		return err
	}
	if res.ExitCode > 1 && res.ExitCode != 128 {
		return fmt.Errorf("osv-scanner exited with %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	fmt.Fprintf(a.Stdout, "Vulnerability databases for the ecosystems of %s are cached in %s. Offline audits use them.\n", r, dir)
	return nil
}
