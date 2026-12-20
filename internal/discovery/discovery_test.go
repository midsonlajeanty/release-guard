package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, c := range files {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMonorepoDetection(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"web/package.json":         `{"dependencies":{"react":"18.0.0","next":"14.0.0"}}`,
		"web/package-lock.json":    `{}`,
		"web/src/App.tsx":          "export const App = () => null\n",
		"api/go.mod":               "module example.com/api\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
		"api/main.go":              "package main\n",
		"api/main_test.go":         "package main\n",
		"node_modules/x/index.js":  "module.exports = 1\n",
		"deploy/k8s.yaml":          "apiVersion: apps/v1\nkind: Deployment\n",
		".github/workflows/ci.yml": "on: push\njobs: {}\n",
		"openapi.yaml":             "openapi: 3.1.0\ninfo: {title: x, version: '1'}\n",
	})
	p, err := Discover(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Components) != 2 {
		t.Fatalf("expected 2 components, got %+v", p.Components)
	}
	for _, trait := range []string{"monorepo", "web-ui", "backend", "api", "kubernetes", "github-actions", "tests"} {
		if !p.Has(trait) {
			t.Errorf("missing trait %s (have %v)", trait, p.Traits)
		}
	}
	var frameworks []string
	for _, c := range p.Components {
		frameworks = append(frameworks, c.Frameworks...)
	}
	for _, f := range []string{"React", "Next.js", "Gin"} {
		if !slices.Contains(frameworks, f) {
			t.Errorf("missing framework %s in %v", f, frameworks)
		}
	}
	for _, f := range p.FilesOf("source") {
		if strings.HasPrefix(f, "node_modules/") {
			t.Fatal("ignored directories must not be scanned")
		}
	}
}

func TestExcludeAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, map[string]string{"secret.py": "x = 1\n"})
	write(t, root, map[string]string{"app.py": "print(1)\n", "gen/big.py": "x = 2\n"})
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("symlinks unsupported")
	}
	p, err := Discover(root, Options{Exclude: []string{"gen/"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range p.FilesOf("python") {
		if f != "app.py" {
			t.Fatalf("unexpected file %s", f)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"tests/**", "tests/a/b.py", true},
		{"**/*.min.js", "web/dist/a.min.js", true},
		{"gen/", "gen/x/y.go", true},
		{"*.py", "a/b.py", true},
		{"docs/*.md", "docs/sub/x.md", false},
		{"vendor", "src/vendorized.go", false},
	}
	for _, c := range cases {
		if got := Match(c.pattern, c.path); got != c.want {
			t.Errorf("Match(%q, %q) = %v", c.pattern, c.path, got)
		}
	}
}

func TestOneLineOpenAPIDocumentIsFound(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"openapi.json": `{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {}}`,
		"api.yaml":     "openapi: 3.1.0\npaths: {}\n",
		"other.json":   `{"tool": {"openapi": "3.1.0"}}`,
	})
	p, err := Discover(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.FilesOf(GroupOpenAPI), " "); got != "api.yaml openapi.json" {
		t.Errorf("OpenAPI documents: %q", got)
	}
}

func TestFileLimitIsReported(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a.py", "b.py", "c.py"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte("x = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer func(n int) { maxFiles = n }(maxFiles)
	maxFiles = 2
	p, err := Discover(root, Options{})
	if err != nil || !p.Truncated {
		t.Fatalf("a truncated inventory must be reported: %v %v", p.Truncated, err)
	}
}
