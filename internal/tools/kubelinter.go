package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

type kubeLinterAdapter struct{}

func (kubeLinterAdapter) Definition() Definition {
	return Definition{
		ID: "kube-linter", Name: "KubeLinter", Kind: "external", Binary: "kube-linter", Homepage: "https://docs.kubelinter.io",
		License: "Apache-2.0", Capabilities: []string{"kubernetes-lint", "helm-lint"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install kube-linter", "brew install kube-linter"}, Network: "none",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Static checks on manifests and rendered Helm charts, never on a cluster. Charts are rendered from a copy of their regular files, without values.schema.json or packaged subcharts. The project's .kube-linter.yaml is ignored. Findings have no line number.",
	}
}

func (kubeLinterAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if len(p.FilesOf("kubernetes"))+len(p.FilesOf("helm")) == 0 {
		return false, "no Kubernetes manifests or Helm charts"
	}
	return true, ""
}

var (
	kubeLinterUnreadable = regexp.MustCompile(`(?m)^Warning: failed to load object from (.+?): (failed to .+)$`)
	kubeLinterHigh       = map[string]bool{"privileged-container": true, "docker-sock": true, "host-pid": true, "host-ipc": true, "sensitive-host-mounts": true, "cluster-admin-role-binding": true}
	kubeLinterLow        = map[string]bool{
		"unset-cpu-requirements": true, "unset-memory-requirements": true, "no-anti-affinity": true, "deprecated-service-account-field": true,
		"no-read-only-root-fs": true, "pdb-unhealthy-pod-eviction-policy": true, "dnsconfig-options": true, "job-ttl-seconds-after-finished": true,
	}
)

func (kubeLinterAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	cfg := filepath.Join(rc.TempDir, "kube-linter.yaml")
	if err := os.WriteFile(cfg, []byte("checks: {}\n"), 0o600); err != nil {
		return Output{}, err
	}
	targets := abs(rc.Root, groupFiles(rc.Profile, "kubernetes"))
	charts := map[string]string{}
	skipped := Output{}
	for i, chart := range groupFiles(rc.Profile, "helm") {
		dir := path.Dir(chart)
		copied := filepath.Join(rc.TempDir, "charts", strconv.Itoa(i))
		if err := copyChart(rc.Root, dir, copied, &skipped); err != nil {
			return Output{}, err
		}
		charts[copied] = dir
		targets = append(targets, copied)
	}
	rel := func(p string) string {
		for copied, dir := range charts {
			if r, err := filepath.Rel(copied, p); err == nil && filepath.IsLocal(r) {
				return path.Join(dir, filepath.ToSlash(r))
			}
			if p == copied {
				return dir
			}
		}
		return Rel(rc.Root, p)
	}
	out, err := run(ctx, rc, rc.TempDir, nil, append([]string{"lint", "--verbose", "--config", cfg, "--format", "json", "--with-color=false"}, targets...)...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	out.Unanalyzed = append(out.Unanalyzed, skipped.Unanalyzed...)
	for _, m := range kubeLinterUnreadable.FindAllSubmatch(out.Stderr, -1) {
		p := string(m[1])
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			p = filepath.Join(p, "Chart.yaml")
		}
		reason := strings.ReplaceAll(string(m[2]), rc.Root, "")
		for copied := range charts {
			reason = strings.ReplaceAll(reason, copied, "")
		}
		out.unanalyzed(rel(p), 0, reason)
	}
	if len(out.Raw) == 0 && strings.Contains(string(out.Stderr), "no valid objects found") {
		return out, nil
	}
	var doc struct {
		Summary *struct{} `json:"Summary"`
		Reports []struct {
			Check       string
			Remediation string
			Diagnostic  struct{ Message string }
			Object      struct {
				Metadata  struct{ FilePath string }
				K8sObject struct {
					Namespace, Name  string
					GroupVersionKind struct{ Kind string }
				}
			}
		}
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || doc.Summary == nil {
		return failed(out, fmt.Sprintf("kube-linter exited with %d: %s", out.ExitCode, out.Reason))
	}
	for _, r := range doc.Reports {
		sev := model.SeverityMedium
		switch {
		case kubeLinterHigh[r.Check]:
			sev = model.SeverityHigh
		case kubeLinterLow[r.Check]:
			sev = model.SeverityLow
		}
		object := r.Object.K8sObject.GroupVersionKind.Kind + " " + r.Object.K8sObject.Name
		rel := rel(r.Object.Metadata.FilePath)
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "kube-linter." + r.Check, Title: object + ": " + firstSentence(r.Diagnostic.Message), Description: r.Diagnostic.Message,
			Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: rel, ControlID: "RG-16.C7",
			Fingerprint:    "kube-linter:" + r.Check + ":" + rel + ":" + r.Object.K8sObject.Namespace + ":" + object + ":" + r.Diagnostic.Message,
			Recommendation: r.Remediation,
		})
	}
	return out, nil
}

// copyChart copies the regular files of a chart: Helm follows links in .Files and fetches remote $ref in values.schema.json, and it would do both from the project.
func copyChart(root, dir, dst string, skipped *Output) error {
	src := filepath.Join(root, filepath.FromSlash(dir))
	return filepath.WalkDir(src, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		r, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		name := path.Join(dir, filepath.ToSlash(r))
		switch {
		case e.IsDir():
			if p != src && slices.Contains(discovery.IgnoredDirNames(), e.Name()) {
				return filepath.SkipDir
			}
			return nil
		case !e.Type().IsRegular():
			return nil
		case e.Name() == "values.schema.json":
			skipped.unanalyzed(name, 0, "the values schema is not applied: Helm would fetch its remote references")
			return nil
		case strings.HasSuffix(e.Name(), ".tgz") || strings.HasSuffix(e.Name(), ".tar.gz"):
			skipped.unanalyzed(name, 0, "packaged subcharts are not rendered: unpack them into charts/ to lint them")
			return nil
		}
		return mirrorAs(root, dst, name, filepath.ToSlash(r))
	})
}
