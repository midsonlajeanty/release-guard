package tools_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

type expectation struct {
	rule string
	path string
	line int
}

var pythonFixture = map[string][]expectation{
	"semgrep":    {{"rg.python.sql-string-format", "app.py", 20}, {"rg.python.subprocess-shell", "app.py", 27}, {"rg.python.yaml-unsafe-load", "app.py", 32}, {"rg.python.requests-no-timeout", "app.py", 37}, {"rg.python.flask-debug", "app.py", 57}},
	"gitleaks":   {{"gitleaks.generic-api-key", "app.py", 9}},
	"bandit":     {{"bandit.B602", "app.py", 27}, {"bandit.B506", "app.py", 32}},
	"ruff":       {{"ruff.", "app.py", 0}},
	"shellcheck": {{"shellcheck.SC2086", "scripts/deploy.sh", 0}},
	"hadolint":   {{"hadolint.DL3007", "Dockerfile", 1}},
	"actionlint": {{"actionlint.untrusted-input", ".github/workflows/ci.yml", 14}},
	"zizmor":     {{"zizmor.", ".github/workflows/ci.yml", 0}},
	"trivy":      {{"trivy.", "Dockerfile", 0}},
}

func TestAdaptersAgainstRealTools(t *testing.T) {
	if testing.Short() {
		t.Skip("runs real scanners")
	}
	root, err := filepath.Abs("../../fixtures/python-api")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := discovery.Discover(root, discovery.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range tools.External() {
		def := ad.Definition()
		want, ok := pythonFixture[def.ID]
		if !ok {
			continue
		}
		t.Run(def.ID, func(t *testing.T) {
			res := tools.Resolve(context.Background(), def)
			if !res.Found {
				t.Skipf("%s not installed", def.ID)
			}
			if ok, why := ad.Applicable(profile); !ok {
				t.Fatalf("adapter not applicable: %s", why)
			}
			out, err := ad.Run(context.Background(), tools.RunContext{
				Root: root, Profile: profile, Binary: res.Path, Version: res.Version,
				Permissions: model.Permissions{Network: model.NetworkOff}, Timeout: 2 * time.Minute, TempDir: t.TempDir(),
			})
			if err != nil || out.Status != model.ExecOK {
				t.Fatalf("status %s reason %q err %v", out.Status, out.Reason, err)
			}
			for _, w := range want {
				if !found(out.Findings, w) {
					t.Errorf("missing %+v in %d findings", w, len(out.Findings))
				}
			}
			for _, f := range out.Findings {
				if f.Path == "" && def.ID != "trivy" {
					continue
				}
				if filepath.IsAbs(f.Path) || strings.HasPrefix(f.Path, "..") {
					t.Errorf("finding path must be relative to the root: %q", f.Path)
				}
				if f.Severity == "" || f.RuleID == "" || f.Title == "" {
					t.Errorf("incomplete finding %+v", f)
				}
				if strings.Contains(f.Snippet, "tok_8f2kQ9zLx7Vb3nWp4R6tYh1MaZ5cE0dG") {
					t.Errorf("%s leaked the fixture secret in a snippet", def.ID)
				}
			}
		})
	}
}

func found(fs []tools.RawFinding, w expectation) bool {
	for _, f := range fs {
		if strings.HasPrefix(f.RuleID, w.rule) && f.Path == w.path && (w.line == 0 || f.Line == w.line) {
			return true
		}
	}
	return false
}
