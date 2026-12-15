package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/catalog"
	"github.com/midsonlajeanty/release-guard/internal/config"
	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/execx"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/native"
	"github.com/midsonlajeanty/release-guard/internal/pentest"
	"github.com/midsonlajeanty/release-guard/internal/policy"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

type Options struct {
	Root        string
	ConfigPath  string
	Profile     string
	Selection   []string
	Permissions model.Permissions
	Concurrency int
	Timeout     time.Duration
	Baseline    string
	Progress    func(Event)
	ManagedDirs []string
}

type Event struct {
	Kind    string
	Tool    string
	Message string
}

type PlannedControl struct {
	Control catalog.Control `json:"control"`
	State   model.State     `json:"state,omitempty"`
	Reason  string          `json:"reason,omitempty"`
	Tools   []string        `json:"tools,omitempty"`
}

type PlannedAudit struct {
	Audit      catalog.Audit    `json:"audit"`
	Selected   bool             `json:"selected"`
	Applicable bool             `json:"applicable"`
	Mandatory  bool             `json:"mandatory"`
	Reason     string           `json:"reason,omitempty"`
	Controls   []PlannedControl `json:"controls"`
}

type PlannedTool struct {
	ID         string           `json:"id"`
	Definition tools.Definition `json:"definition"`
	Path       string           `json:"path,omitempty"`
	Version    string           `json:"version,omitempty"`
	Run        bool             `json:"run"`
	Reason     string           `json:"reason,omitempty"`
	Controls   []string         `json:"controls"`
	adapter    tools.Adapter
}

type Plan struct {
	Root        string               `json:"root"`
	Revision    model.Revision       `json:"revision"`
	Project     model.ProjectProfile `json:"project"`
	Policy      policy.Effective     `json:"policy"`
	Permissions model.Permissions    `json:"permissions"`
	Selection   []string             `json:"selection,omitempty"`
	Audits      []PlannedAudit       `json:"audits"`
	Tools       []PlannedTool        `json:"tools"`
	Config      *config.Config       `json:"-"`
	opts        Options
	registry    *tools.Registry
}

func Registry() *tools.Registry {
	adapters := append(tools.External(), native.All()...)
	adapters = append(adapters, pentest.Adapter{})
	return tools.NewRegistry(adapters...)
}

func BuildPlan(ctx context.Context, opts Options) (*Plan, error) {
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(root, opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	eff, err := policy.Resolve(opts.Profile, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Network == model.NetworkOff {
		opts.Permissions.Network = model.NetworkOff
	}
	profile, err := discovery.Discover(root, discovery.Options{Exclude: cfg.Exclude})
	if err != nil {
		return nil, err
	}
	if cfg.Project.Name != "" {
		profile.Name = cfg.Project.Name
	}
	cat, err := catalog.Load()
	if err != nil {
		return nil, err
	}
	selection, err := normalizeSelection(cat, opts.Selection)
	if err != nil {
		return nil, err
	}
	p := &Plan{
		Root: root, Revision: Revision(ctx, root), Project: profile, Policy: eff, Permissions: opts.Permissions,
		Selection: selection, Config: cfg, opts: opts, registry: Registry(),
	}
	toolIndex := map[string]int{}
	for _, a := range cat.Audits {
		pa := PlannedAudit{Audit: a, Mandatory: eff.IsMandatory(a.Slug)}
		pa.Selected, pa.Reason = isSelected(a, selection, eff, cfg)
		pa.Applicable = true
		if ok, why := catalog.Applies(a.AppliesWhen, profile); !ok {
			pa.Applicable = false
			if pa.Reason == "" {
				pa.Reason = why
			}
		}
		for _, ctl := range a.Controls {
			pc := PlannedControl{Control: ctl}
			switch {
			case !pa.Selected:
				pc.State, pc.Reason = model.StateSkipped, pa.Reason
			case !pa.Applicable:
				pc.State, pc.Reason = model.StateNotApplicable, pa.Reason
			default:
				p.planControl(ctx, &pc, profile, cfg, toolIndex)
			}
			pa.Controls = append(pa.Controls, pc)
		}
		p.Audits = append(p.Audits, pa)
	}
	return p, nil
}

func normalizeSelection(cat *catalog.Catalog, sel []string) ([]string, error) {
	var out []string
	for _, s := range sel {
		if s == "all" {
			return nil, nil
		}
		a, ok := cat.Audit(s)
		if !ok {
			return nil, fmt.Errorf("unknown audit %q (valid: %s)", s, strings.Join(cat.Slugs(), ", "))
		}
		out = append(out, a.Slug)
	}
	return out, nil
}

func isSelected(a catalog.Audit, selection []string, eff policy.Effective, cfg *config.Config) (bool, string) {
	if len(selection) > 0 {
		for _, s := range selection {
			if s == a.Slug {
				return true, ""
			}
		}
		return false, "not selected for this run"
	}
	for _, e := range cfg.Audits.Exclude {
		if e == a.Slug || e == a.ID {
			return false, "excluded by release-guard.yaml"
		}
	}
	if len(cfg.Audits.Include) > 0 {
		for _, i := range cfg.Audits.Include {
			if i == a.Slug || i == a.ID {
				return true, ""
			}
		}
		return false, "not included by release-guard.yaml"
	}
	if !eff.Includes(a.Slug) && !eff.IsMandatory(a.Slug) {
		return false, "not part of the " + eff.Name + " profile"
	}
	return true, ""
}

func (p *Plan) planControl(ctx context.Context, pc *PlannedControl, profile model.ProjectProfile, cfg *config.Config, toolIndex map[string]int) {
	ctl := pc.Control
	if ok, why := catalog.Applies(ctl.AppliesWhen, profile); !ok {
		pc.State, pc.Reason = model.StateNotApplicable, why
		return
	}
	switch ctl.Method {
	case catalog.MethodAgent:
		pc.State, pc.Reason = model.StateNotExecuted, "requires agent or human review (release-guard record)"
		return
	case catalog.MethodManual:
		pc.State, pc.Reason = model.StateNotExecuted, "requires manual verification (release-guard record)"
		return
	}
	if ctl.Active && !p.Permissions.ActiveTesting {
		pc.State, pc.Reason = model.StateSkipped, "active testing is not authorized; pass --target with an authorized URL"
		return
	}
	if ctl.ExecProject && !p.Permissions.ExecProject {
		pc.State, pc.Reason = model.StateSkipped, "executes project code; pass --allow-exec to authorize"
		return
	}
	var missing, disabled, inapplicable []string
	for _, id := range ctl.Tools {
		if cfg.ToolDisabled(id) {
			disabled = append(disabled, id)
			continue
		}
		adapter, ok := p.registry.Get(id)
		if !ok {
			missing = append(missing, id+" (no adapter)")
			continue
		}
		if ok, why := adapter.Applicable(profile); !ok {
			inapplicable = append(inapplicable, id+": "+why)
			continue
		}
		idx, seen := toolIndex[id]
		if !seen {
			def := adapter.Definition()
			res := tools.Resolve(ctx, def, p.opts.ManagedDirs...)
			pt := PlannedTool{ID: id, Definition: def, Path: res.Path, Version: res.Version, Run: res.Found, adapter: adapter}
			if !res.Found {
				pt.Reason = "not installed"
			}
			p.Tools = append(p.Tools, pt)
			idx = len(p.Tools) - 1
			toolIndex[id] = idx
		}
		p.Tools[idx].Controls = append(p.Tools[idx].Controls, ctl.ID)
		if p.Tools[idx].Run {
			pc.Tools = append(pc.Tools, id)
		} else {
			missing = append(missing, id)
		}
	}
	switch {
	case len(pc.Tools) > 0:
	case len(missing) > 0:
		pc.State, pc.Reason = model.StateNotExecuted, "tool not installed: "+strings.Join(missing, ", ")+" (see release-guard tools list)"
	case len(disabled) > 0:
		pc.State, pc.Reason = model.StateSkipped, "tool disabled by release-guard.yaml: "+strings.Join(disabled, ", ")
	default:
		pc.State, pc.Reason = model.StateNotApplicable, strings.Join(inapplicable, "; ")
	}
}

func Revision(ctx context.Context, root string) model.Revision {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return model.Revision{Tree: treeFingerprint(root)}
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		if out := git(ctx, gitPath, root, "rev-parse", "--is-inside-work-tree"); out != "true" {
			return model.Revision{Tree: treeFingerprint(root)}
		}
	}
	r := model.Revision{VCS: "git"}
	r.Commit = git(ctx, gitPath, root, "rev-parse", "HEAD")
	r.Branch = git(ctx, gitPath, root, "rev-parse", "--abbrev-ref", "HEAD")
	r.Tag = git(ctx, gitPath, root, "describe", "--tags", "--exact-match")
	status := git(ctx, gitPath, root, "status", "--porcelain", "--untracked-files=all")
	r.Dirty = status != ""
	if r.Dirty {
		abs, _ := filepath.Abs(gitPath)
		res, err := execx.Run(ctx, execx.Command{Path: abs, Args: []string{"-C", root, "diff", "HEAD", "--binary"}, Timeout: time.Minute})
		sum := sha256.New()
		sum.Write([]byte(status))
		if err == nil {
			sum.Write(res.Stdout)
		}
		r.Tree = hex.EncodeToString(sum.Sum(nil))[:16]
	}
	return r
}

func treeFingerprint(root string) string {
	sum := sha256.New()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && p != root && discovery.InIgnoredDir(filepath.ToSlash(mustRel(root, p))+"/") {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			fmt.Fprintf(sum, "%s\x00%d\x00%d\n", mustRel(root, p), fi.Size(), fi.ModTime().UnixNano())
		}
		return nil
	})
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

func mustRel(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return rel
}

func git(ctx context.Context, gitPath, dir string, args ...string) string {
	abs, _ := filepath.Abs(gitPath)
	res, err := execx.Run(ctx, execx.Command{Path: abs, Args: append([]string{"-C", dir}, args...), Timeout: 10 * time.Second, MaxOutput: 1 << 16})
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	return strings.TrimSpace(string(res.Stdout))
}
