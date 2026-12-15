package tools_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

func writeProject(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runTool(t *testing.T, id, root string, network string) tools.Output {
	t.Helper()
	if testing.Short() {
		t.Skip("runs real scanners")
	}
	profile, err := discovery.Discover(root, discovery.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range tools.External() {
		if ad.Definition().ID != id {
			continue
		}
		res := tools.Resolve(context.Background(), ad.Definition())
		if !res.Found {
			t.Skipf("%s not installed", id)
		}
		if ok, why := ad.Applicable(profile); !ok {
			t.Fatalf("not applicable: %s", why)
		}
		out, err := ad.Run(context.Background(), tools.RunContext{
			Root: root, Profile: profile, Binary: res.Path, Version: res.Version,
			Permissions: model.Permissions{Network: network}, Timeout: 3 * time.Minute, TempDir: t.TempDir(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	t.Fatalf("no adapter %s", id)
	return tools.Output{}
}

func TestBrokenFilesAreReportedNotSilentlyClean(t *testing.T) {
	const validWorkflow = "name: ok\non: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
	broken := map[string]string{
		"app.py":                    "import subprocess\nsubprocess.call(cmd, shell=True\ndef (:\n",
		"ok.py":                     "x = 1\n",
		"web/a.js":                  "const = ;\neval(x\n",
		"Dockerfile":                "FROM alpine:3.20\nRUNN echo \"x\nCOPY\n",
		"run.sh":                    "#!/bin/bash\nif [ 1 ]; then\necho $1\n",
		".github/workflows/bad.yml": "name: x\non: [push\njobs:\n  a: {\n",
		".github/workflows/ok.yml":  validWorkflow,
		"main.tf":                   "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \n",
		"go.mod":                    "module example.com/x\n\ngo 1.25\n",
		"main.go":                   "package main\n\nfunc main() { undefined() }\n",
	}
	for id, path := range map[string]string{
		"bandit": "app.py", "ruff": "app.py", "biome": "web/a.js", "hadolint": "Dockerfile", "shellcheck": "run.sh",
		"actionlint": ".github/workflows/bad.yml", "zizmor": ".github/workflows/bad.yml", "trivy": "main.tf", "golangci-lint": "main.go",
		"semgrep": "app.py",
	} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, writeProject(t, broken), model.NetworkOff)
			var paths []string
			for _, u := range out.Unanalyzed {
				if u.Reason == "" {
					t.Errorf("no reason for %s", u.Path)
				}
				paths = append(paths, u.Path)
			}
			if !slices.Contains(paths, path) {
				t.Fatalf("%s not reported: status %s reason %q unanalyzed %v\nstderr: %s", path, out.Status, out.Reason, paths, out.Stderr)
			}
			for _, clean := range []string{"ok.py", ".github/workflows/ok.yml"} {
				if slices.Contains(paths, clean) {
					t.Errorf("%s is valid but reported as unanalyzed", clean)
				}
			}
		})
	}
}

func TestHelmTemplatesAreNotReportedAsBroken(t *testing.T) {
	root := writeProject(t, map[string]string{
		"chart/Chart.yaml":            "apiVersion: v2\nname: x\nversion: 0.1.0\n",
		"chart/templates/deploy.yaml": "{{- if .Values.on }}\napiVersion: apps/v1\nkind: Deployment\nspec:\n  hostNetwork: {{ .Values.h }}\n{{- end }}\n",
		"a.py":                        "x = 1\n",
	})
	if out := runTool(t, "semgrep", root, model.NetworkOff); len(out.Unanalyzed) > 0 {
		t.Fatalf("chart templates reported: %+v", out.Unanalyzed)
	}
}

func TestBiomeIgnoresRepositoryConfiguration(t *testing.T) {
	root := writeProject(t, map[string]string{
		"biome.json":          `{"linter":{"enabled":false},"files":{"includes":["!**"]}}`,
		"pkg/biome.json":      `{"root":true,"linter":{"enabled":false}}`,
		"a.js":                "eval(globalThis.x);\n",
		"pkg/b.ts":            "debugger;\n",
		"node_modules/x/c.js": "debugger;\n",
	})
	out := runTool(t, "biome", root, model.NetworkOff)
	if out.Status != model.ExecOK {
		t.Fatalf("status %s: %s", out.Status, out.Reason)
	}
	for _, w := range []expectation{{"biome.noGlobalEval", "a.js", 1}, {"biome.noDebugger", "pkg/b.ts", 1}} {
		if !found(out.Findings, w) {
			t.Errorf("missing %+v in %+v", w, out.Findings)
		}
	}
	for _, f := range out.Findings {
		if strings.HasPrefix(f.Path, "node_modules") {
			t.Errorf("node_modules analyzed: %+v", f)
		}
	}
}

func TestLizardThresholdsAndHostileWhitelist(t *testing.T) {
	body := func(name string, branches int) string {
		return "def " + name + "(x):\n" + strings.Repeat("    if x:\n        x = 1\n", branches) + "    return x\n"
	}
	root := writeProject(t, map[string]string{
		"whitelizer.txt": "over\nhuge\n",
		".gitignore":     "*.py\n",
		"a.py":           body("under", 19) + body("over", 20) + body("huge", 50),
	})
	out := runTool(t, "lizard", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 {
		t.Fatalf("status %s %s, findings %+v", out.Status, out.Reason, out.Findings)
	}
	if out.Findings[0].Severity != model.SeverityLow || out.Findings[1].Severity != model.SeverityMedium || out.Findings[0].Path != "a.py" {
		t.Fatalf("unexpected findings %+v", out.Findings)
	}
}

func TestOnlineToolsDoNotRunOffline(t *testing.T) {
	root := writeProject(t, map[string]string{"go.mod": "module example.com/x\n\ngo 1.25\n", "go.sum": "", "main.go": "package main\n\nfunc main() {}\n"})
	for _, id := range []string{"govulncheck", "osv-licenses"} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, root, model.NetworkOff)
			if out.Status != model.ExecNoInput || out.Reason == "" || len(out.Command) > 0 {
				t.Fatalf("status %s reason %q command %v", out.Status, out.Reason, out.Command)
			}
		})
	}
}
