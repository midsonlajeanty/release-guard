package tools_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

func TestResolvedDepsReportsWhatItCouldNotResolve(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte("#!/bin/sh\necho 'npm error 404 Not Found - @acme/private' >&2\nexit 1\n"), 0o700); err != nil { //nolint:gosec // test stand-in
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeProject(t, map[string]string{
		"package.json":             `{"dependencies": {"@acme/private": "1.0.0"}}`,
		"locked/package.json":      `{"workspaces": ["sub"]}`,
		"locked/package-lock.json": `{"lockfileVersion": 3, "packages": {}}`,
		"locked/sub/package.json":  `{"dependencies": {"left-pad": "1.0.0"}}`,
	})
	if out := runTool(t, "resolved-deps", root, model.NetworkOff); out.Status != model.ExecSkipped {
		t.Errorf("offline must skip: %s %s", out.Status, out.Reason)
	}
	out := runTool(t, "resolved-deps", root, model.NetworkMetadata)
	if out.Status != model.ExecNoInput || len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "package.json" || !strings.Contains(out.Unanalyzed[0].Reason, "404 Not Found") {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Unanalyzed)
	}
}

func TestResolvedDepsFindsVulnerableVersions(t *testing.T) {
	if os.Getenv("RG_TEST_NETWORK") != "1" {
		t.Skip("set RG_TEST_NETWORK=1 to ask the npm and Packagist registries")
	}
	root := writeProject(t, map[string]string{
		"web/package.json":  "{\n  \"name\": \"web\",\n  \"dependencies\": {\n    \"lodash\": \"4.17.20\"\n  }\n}\n",
		"api/composer.json": "{\n  \"require\": {\n    \"guzzlehttp/guzzle\": \"7.4.0\"\n  }\n}\n",
	})
	out := runTool(t, "resolved-deps", root, model.NetworkMetadata)
	paths := map[string]bool{}
	for _, f := range out.Findings {
		if !strings.HasPrefix(f.RuleID, "resolved-deps.") || f.ControlID != "RG-04.C13" {
			t.Errorf("unexpected finding %+v", f)
		}
		paths[f.Path+":"+strings.Fields(f.Title)[0]] = f.Line > 0
	}
	if out.Status != model.ExecOK || !paths["web/package.json:lodash"] || !paths["api/composer.json:guzzlehttp/guzzle"] {
		t.Fatalf("status %s: %s %v %+v", out.Status, out.Reason, paths, out.Unanalyzed)
	}
	if _, err := os.Stat(filepath.Join(root, "web", "package-lock.json")); err == nil {
		t.Error("a lockfile was written into the project")
	}
}
