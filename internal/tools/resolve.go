package tools

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/execx"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type resolver struct {
	binary   string
	lockfile string
	locks    []string
	args     []string
	copyAll  bool
	unsafe   []string
}

var resolvers = map[string]resolver{
	"npm":       {"npm", "package-lock.json", []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}, []string{"install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"}, false, nil},
	"packagist": {"composer", "composer.lock", []string{"composer.lock"}, []string{"update", "--no-install", "--no-scripts", "--no-plugins", "--no-interaction", "--ignore-platform-reqs", "--no-progress"}, false, nil},
	"cargo":     {"cargo", "Cargo.lock", []string{"Cargo.lock"}, []string{"generate-lockfile"}, true, []string{".cargo", "rust-toolchain", "rust-toolchain.toml"}},
}

type resolveAdapter struct{}

func (resolveAdapter) Definition() Definition {
	return Definition{
		ID: "resolved-deps", Name: "Dependencies resolved without a lockfile (OSV-Scanner)", Kind: "external", Binary: "osv-scanner", Homepage: "https://google.github.io/osv-scanner/",
		License: "Apache-2.0", Capabilities: []string{"dependency-vulnerabilities"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install osv-scanner", "npm, Composer or Cargo for the components to resolve"},
		Network: "asks the package registries for versions and sends package names and versions to api.osv.dev; skipped offline",
		Risk:    RiskPassive, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "For npm, Composer and Cargo manifests without a lockfile, resolves the versions a fresh install would pick today in a temporary copy, without scripts, plugins or the project's npm and Cargo settings, and checks them with OSV-Scanner. Nothing is installed. The versions found may differ from the ones deployed.",
	}
}

func (resolveAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	for _, c := range p.Components {
		if _, ok := resolvers[c.Ecosystem]; ok && len(c.Lockfiles) == 0 {
			return true, ""
		}
	}
	return false, "every npm, Composer and Cargo manifest has a lockfile"
}

func (resolveAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	manifestLines := fileLines{}
	if rc.Offline() {
		return Output{Status: model.ExecSkipped, Reason: "resolving versions needs the package registries: run without --offline"}, nil
	}
	tree := filepath.Join(rc.TempDir, "resolved")
	combined := Output{Status: model.ExecOK}
	manifests := map[string]string{}
	for _, c := range rc.Profile.Components {
		r, ok := resolvers[c.Ecosystem]
		if !ok || len(c.Lockfiles) > 0 || isIgnoredPath(c.Manifest) || lockedAbove(rc.Root, c.Path, r.locks) {
			continue
		}
		binary, found := execx.LookPath(r.binary)
		if !found {
			combined.unanalyzed(c.Manifest, 0, r.binary+" is not installed: versions not resolved")
			continue
		}
		dir := filepath.Join(tree, filepath.FromSlash(c.Path))
		var err error
		if r.copyAll {
			err = copyProject(ctx, filepath.Join(rc.Root, filepath.FromSlash(c.Path)), dir, r.unsafe...)
		} else {
			err = mirrorAs(rc.Root, dir, c.Manifest, path.Base(c.Manifest))
		}
		if err != nil {
			return Output{}, err
		}
		for _, name := range r.unsafe {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return Output{}, err
			}
		}
		tool := rc
		tool.Binary = binary
		out, err := run(ctx, tool, dir, map[string]string{"COMPOSER_NO_AUDIT": "1", "COMPOSER_NO_SECURITY_BLOCKING": "1", "npm_config_update_notifier": "false"}, r.args...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		if _, statErr := os.Stat(filepath.Join(dir, r.lockfile)); out.ExitCode != 0 || statErr != nil {
			combined.unanalyzed(c.Manifest, 0, r.binary+" could not resolve the versions: "+lastText(string(out.Raw)+"\n"+string(out.Stderr)))
			continue
		}
		manifests[path.Join(c.Path, r.lockfile)] = c.Manifest
	}
	if len(manifests) == 0 {
		combined.Status = model.ExecNoInput
		combined.Reason = "no versions resolved"
		if len(combined.Unanalyzed) == 0 {
			combined.Reason = "every manifest is covered by a lockfile"
		}
		return combined, nil
	}
	scan := rc
	scan.Root, scan.Exclude = tree, nil
	out, err := osvAdapter{}.Run(ctx, scan)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	out.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
	for i := range out.Findings {
		f := &out.Findings[i]
		manifest, ok := manifests[f.Path]
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(f.Title, " ")
		f.RuleID = strings.Replace(f.RuleID, "osv.", "resolved-deps.", 1)
		f.Path, f.Line, f.ControlID, f.Confidence = manifest, manifestLines.lineOf(rc.Root, manifest, name), "RG-04.C13", model.ConfidenceMedium
		f.Description = strings.TrimSpace(f.Description + " Resolved today because no lockfile is committed: the deployed version may differ.")
		f.Fingerprint = strings.Replace(f.Fingerprint, "osv:", "resolved:", 1)
	}
	return out, nil
}

func lockedAbove(root, dir string, locks []string) bool {
	for d := path.Dir(dir); ; d = path.Dir(d) {
		for _, l := range locks {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(d), l)); err == nil {
				return true
			}
		}
		if d == "." || d == "/" {
			return false
		}
	}
}
