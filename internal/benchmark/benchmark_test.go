package benchmark

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/midsonlajeanty/release-guard/internal/engine"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type rule struct {
	Rule    string `yaml:"rule"`
	Path    string `yaml:"path"`
	Line    int    `yaml:"line"`
	Network bool   `yaml:"network"`
}

type expected struct {
	Project   string `yaml:"project"`
	Discovery struct {
		Languages  []string `yaml:"languages"`
		Frameworks []string `yaml:"frameworks"`
		Traits     []string `yaml:"traits"`
	} `yaml:"discovery"`
	Expect []rule `yaml:"expect"`
	Forbid []rule `yaml:"forbid"`
}

type occurrence struct {
	rule, path string
	line       int
}

func (r rule) matches(o occurrence) bool {
	ok := o.rule == r.Rule
	if strings.HasSuffix(r.Rule, "*") {
		ok = strings.HasPrefix(o.rule, strings.TrimSuffix(r.Rule, "*"))
	} else if !ok && !strings.Contains(r.Rule[strings.LastIndex(r.Rule, ".")+1:], "-") {
		ok = strings.HasPrefix(o.rule, r.Rule+".")
	}
	return ok && (r.Path == "" || r.Path == o.path) && (r.Line == 0 || r.Line == o.line)
}

func TestFixtures(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every scanner on every fixture")
	}
	network := os.Getenv("RG_BENCH_NETWORK") == "1"
	dirs, _ := filepath.Glob("../../fixtures/*/expected.yaml")
	if len(dirs) == 0 {
		t.Fatal("no fixtures found")
	}
	t.Setenv("RELEASE_GUARD_HOME", t.TempDir())
	var rows []string
	totalExp, totalHit, totalForbid, totalFP, totalUnchecked := 0, 0, 0, 0, 0
	for _, path := range dirs {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var exp expected
		if err := yaml.Unmarshal(data, &exp); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		src := filepath.Dir(path)
		t.Run(exp.Project, func(t *testing.T) {
			root, _ := filepath.Abs(src)
			t.Cleanup(func() { _ = os.RemoveAll(filepath.Join(root, engine.StateDir)) })
			perms := model.Permissions{Network: model.NetworkOff}
			if network {
				perms.Network = model.NetworkMetadata
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			plan, err := engine.BuildPlan(ctx, engine.Options{Root: root, Permissions: perms, Concurrency: 4})
			if err != nil {
				t.Fatal(err)
			}
			run, err := engine.Execute(ctx, plan)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range exp.Discovery.Languages {
				if !hasLanguage(run.Project, l) {
					t.Errorf("discovery: language %s not detected", l)
				}
			}
			for _, tr := range exp.Discovery.Traits {
				if !run.Project.Has(tr) {
					t.Errorf("discovery: trait %s not detected", tr)
				}
			}
			for _, e := range run.Executions {
				if e.Status != model.ExecOK && e.Status != model.ExecSkipped {
					t.Logf("tool %s: %s %s", e.Tool, e.Status, e.Reason)
				}
			}
			var occ []occurrence
			for _, f := range run.Findings {
				for _, o := range f.Occurrences {
					occ = append(occ, occurrence{o.RuleID, o.Location.Path, o.Location.StartLine})
				}
			}
			considered, hit := 0, 0
			for _, e := range exp.Expect {
				if e.Network && !network {
					continue
				}
				considered++
				if anyMatch(e, occ) {
					hit++
				} else {
					t.Errorf("false negative: %+v", e)
				}
			}
			violations, unchecked := 0, 0
			for _, fb := range exp.Forbid {
				if !ranOK(fb.Rule, run.Executions) {
					unchecked++
					continue
				}
				if anyMatch(fb, occ) {
					violations++
					t.Errorf("false positive on probe: %+v", fb)
				}
			}
			totalExp += considered
			totalHit += hit
			checked := len(exp.Forbid) - unchecked
			totalForbid += checked
			totalFP += violations
			totalUnchecked += unchecked
			rows = append(rows, fmt.Sprintf("| %s | %d/%d | %d/%d | %d |", exp.Project, hit, considered, checked-violations, checked, len(run.Findings)))
		})
	}
	sort.Strings(rows)
	mode := "offline"
	if network {
		mode = "network metadata"
	}
	t.Logf("\nMode: %s\n\n| Fixture | Expected detected | Clean probes kept clean | Findings after dedup |\n|---|---|---|---|\n%s\n\nRecall on planted flaws: %d/%d. False positives on clean probes: %d/%d. Clean probes not checked because their scanner did not run: %d.",
		mode, strings.Join(rows, "\n"), totalHit, totalExp, totalFP, totalForbid, totalUnchecked)
}

// ranOK tells whether the scanner behind a probe rule ran, so that a missing scanner never counts as a clean probe.
func ranOK(rule string, execs []model.ToolExecution) bool {
	parts := strings.SplitN(rule, ".", 3)
	tool := parts[0]
	if tool == "rg" && len(parts) > 1 {
		tool = "rg-" + parts[1]
		if !slices.ContainsFunc(execs, func(e model.ToolExecution) bool { return e.Tool == tool }) {
			tool = "semgrep"
		}
	}
	return slices.ContainsFunc(execs, func(e model.ToolExecution) bool { return e.Tool == tool && e.Status == model.ExecOK })
}

func anyMatch(r rule, occ []occurrence) bool {
	for _, o := range occ {
		if r.matches(o) {
			return true
		}
	}
	return false
}

func hasLanguage(p model.ProjectProfile, name string) bool {
	for _, l := range p.Languages {
		if l.Name == name {
			return true
		}
	}
	return false
}
