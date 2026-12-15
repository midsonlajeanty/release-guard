package tools_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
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
		"bandit": "app.py", "ruff": "app.py", "hadolint": "Dockerfile", "shellcheck": "run.sh",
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
