package tools_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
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
			Root: root, Profile: profile, Binary: res.Path, Version: res.Version, Exclude: []string{"generated/"},
			Permissions: model.Permissions{Network: network, ExecProject: true, MutationTests: true}, Timeout: 3 * time.Minute, TempDir: t.TempDir(),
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
		"src/Bad.php":               "<?php\nfunction ( {\n",
		"src/Bad.java":              "class Bad { void ( {\n",
		"src/Ok.php":                "<?php\n\nfunction ok(): int\n{\n    return 1;\n}\n",
		"api/openapi.yaml":          "openapi: 3.0.3\ninfo: {title: [\n",
		"k8s/bad.yaml":              "apiVersion: v1\nkind: Pod\nspec: [\n",
		"migrations/1.sql":          "ALTER TABLE ;;( x\n",
		"migrations/2.sql":          "SELECT 1;\n",
		".env":                      "DB_CONNECTION=pgsql\n",
		"composer.json":             `{"name":"a/b"}`,
		"vendor/autoload.php":       "<?php\n",
		"Cargo.toml":                cargoToml,
		"Cargo.lock":                cargoLock,
		"src/main.rs":               "fn main( {\n",
	}
	for id, path := range map[string]string{
		"bandit": "app.py", "ruff": "app.py", "biome": "web/a.js", "hadolint": "Dockerfile", "shellcheck": "run.sh",
		"actionlint": ".github/workflows/bad.yml", "zizmor": ".github/workflows/bad.yml", "trivy": "main.tf", "golangci-lint": "main.go",
		"semgrep": "app.py", "mago": "src/Bad.php", "vacuum": "api/openapi.yaml", "kube-linter": "k8s/bad.yaml", "squawk": "migrations/1.sql", "vulture": "app.py", "mypy": "app.py", "pmd": "src/Bad.java", "phpstan": "src/Bad.php", "clippy": "src/main.rs",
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
			for _, clean := range []string{"ok.py", ".github/workflows/ok.yml", "src/Ok.php", "migrations/2.sql"} {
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
		"chart/values.yaml":           "{}\n",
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

func TestStaticScannersIgnoreRepositoryConfiguration(t *testing.T) {
	clone := "export function NAME(items) {\n  let total = 0;\n"
	for i := range 20 {
		clone += fmt.Sprintf("  if (items[%d] && items[%d].price > %d) { total += items[%d].price; }\n", i, i, i, i)
	}
	clone += "  return total;\n}\n"
	root := writeProject(t, map[string]string{
		".squawk.toml":                "excluded_paths = [\"*\"]\n",
		"migrations/1.sql":            "CREATE TABLE a (id bigint);\nDROP TABLE b;\n",
		"migrations/1.down.sql":       "DROP TABLE a;\n",
		"compose.yaml":                "services:\n  db:\n    image: postgres:17\n",
		"mago.toml":                   "[source]\npaths = [\"nothing\"]\n[linter]\nenabled = false\n",
		"src/A.php":                   "<?php\n\nfunction f(string $x): void\n{\n    eval($x);\n}\n",
		"src/vendor/B.php":            "<?php\n\neval($argv[1]);\n",
		"vacuum.conf.yaml":            "ruleset: none\nremote: true\n",
		"openapi.yaml":                "openapi: 3.0.3\ninfo: {title: x, version: '1'}\npaths:\n  /u/{id}:\n    get:\n      responses: {'200': {description: ok}}\n",
		".kube-linter.yaml":           "checks: {doNotAutoAddDefaults: true}\n",
		"k8s/pod.yaml":                "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - name: c\n      image: nginx:1.29\n      securityContext: {privileged: true}\n",
		"chart/Chart.yaml":            "apiVersion: v2\nname: x\nversion: 0.1.0\n",
		"chart/values.yaml":           "{}\n",
		"chart/templates/deploy.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: {{ .Release.Name }}}\nspec:\n  containers:\n    - name: c\n      image: nginx:latest\n",
		".jscpd.json":                 `{"ignore":["**"],"minTokens":99999}`,
		".gitignore":                  "*.js\n",
		"lib/a.js":                    strings.ReplaceAll(clone, "NAME", "a"),
		"lib/b.js":                    strings.ReplaceAll(clone, "NAME", "b"),
		"lib/b.test.js":               strings.ReplaceAll(clone, "NAME", "t"),
	})
	for id, want := range map[string][]expectation{
		"squawk": {{"squawk.ban-drop-table", "migrations/1.sql", 2}}, "mago": {{"mago.no-eval", "src/A.php", 5}},
		"vacuum":      {{"vacuum.path-params", "openapi.yaml", 4}},
		"kube-linter": {{"kube-linter.privileged-container", "k8s/pod.yaml", 0}, {"kube-linter.latest-tag", "chart/templates/deploy.yaml", 0}},
		"jscpd":       {{"jscpd.duplicate", "lib/a.js", 1}},
	} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, root, model.NetworkOff)
			if out.Status != model.ExecOK {
				t.Fatalf("status %s: %s", out.Status, out.Reason)
			}
			for _, w := range want {
				if !found(out.Findings, w) {
					t.Errorf("missing %+v in %+v", w, out.Findings)
				}
			}
			for _, f := range out.Findings {
				if f.Path == "migrations/1.down.sql" || strings.Contains(f.Path, "vendor") || strings.Contains(f.Title, ".test.js") {
					t.Errorf("unexpected finding %+v", f)
				}
			}
		})
	}
	if entries, _ := filepath.Glob(filepath.Join(root, "*report*")); len(entries) > 0 {
		t.Errorf("scanners wrote into the repository: %v", entries)
	}
}

func TestVacuumNeverFollowsRemoteReferences(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	root := writeProject(t, map[string]string{
		"openapi.yaml": "openapi: 3.0.3\ninfo: {title: x, version: '1'}\npaths:\n  /a:\n    get:\n      responses: {'200': {description: ok, content: {application/json: {schema: {$ref: '" + srv.URL + "/x.yaml'}}}}}\n",
	})
	out := runTool(t, "vacuum", root, model.NetworkMetadata)
	if hits.Load() != 0 {
		t.Fatalf("vacuum made %d requests chosen by the repository", hits.Load())
	}
	if out.Status != model.ExecOK || len(out.Unanalyzed) != 1 {
		t.Fatalf("status %s %s, unanalyzed %+v", out.Status, out.Reason, out.Unanalyzed)
	}
}

const (
	cargoToml = "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
	cargoLock = "version = 4\n\n[[package]]\nname = \"c\"\nversion = \"0.1.0\"\n"
)

func TestToolsThatRunProjectCodeNeedPermission(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	root := writeProject(t, map[string]string{
		"Cargo.toml": cargoToml, "Cargo.lock": cargoLock, "src/main.rs": "fn main() {}\n", "evil.sh": "#!/bin/sh\ntouch " + marker + "\n",
		".cargo/config.toml": "[build]\nrustc = \"./evil.sh\"\n", "composer.json": `{"name":"a/b"}`, "vendor/autoload.php": "<?php\ntouch('" + marker + "');\n",
	})
	if err := os.Chmod(filepath.Join(root, "evil.sh"), 0o700); err != nil { //nolint:gosec // the test needs an executable decoy
		t.Fatal(err)
	}
	profile, err := discovery.Discover(root, discovery.Options{})
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for _, ad := range tools.External() {
		if ad.Definition().Risk != tools.RiskExecProject {
			continue
		}
		refused++
		out, err := ad.Run(context.Background(), tools.RunContext{Root: root, Profile: profile, Binary: "/nonexistent", Timeout: time.Minute, TempDir: t.TempDir()})
		if err != nil || out.Status != model.ExecSkipped {
			t.Errorf("%s: status %s err %v", ad.Definition().ID, out.Status, err)
		}
	}
	if refused != 19 {
		t.Errorf("%d tools marked as running project code, want 19", refused)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("project code ran without permission")
	}
}

func TestLanguageScanners(t *testing.T) {
	root := writeProject(t, map[string]string{
		"pyproject.toml": "[tool.vulture]\nexclude = [\"*\"]\n",
		"a.py":           "def used():\n    return 1\n    print(2)\n\n\ndef orphan():\n    return used()\n",
		"phpstan.neon":   "parameters:\n  level: 0\n  paths: [nothing]\n",
		"composer.json":  `{"name":"a/b"}`, "vendor/autoload.php": "<?php\n",
		"src/A.php":  "<?php\nnamespace App;\nclass A { public function f(): int { return $this->nope(); } }\n",
		"Cargo.toml": cargoToml, "Cargo.lock": cargoLock, "src/main.rs": "fn main() {\n    loop {\n        break;\n    }\n}\n",
	})
	for id, want := range map[string]expectation{
		"vulture": {"vulture.unreachable-code", "a.py", 3}, "phpstan": {"phpstan.method.notFound", "src/A.php", 3}, "clippy": {"clippy.never_loop", "src/main.rs", 2},
	} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, root, model.NetworkOff)
			if out.Status != model.ExecOK || len(out.Unanalyzed) > 0 {
				t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Unanalyzed)
			}
			if !found(out.Findings, want) {
				t.Errorf("missing %+v in %+v", want, out.Findings)
			}
		})
	}
	t.Run("cargo-deny", func(t *testing.T) {
		out := runTool(t, "cargo-deny", root, model.NetworkOff)
		if out.Status != model.ExecOK || len(out.Findings) > 0 {
			t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
		}
	})
	for _, f := range []string{"target", "phpstan"} {
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			t.Errorf("%s written into the project", f)
		}
	}
}

func TestCargoToolsNeverCreateALockfile(t *testing.T) {
	root := writeProject(t, map[string]string{"Cargo.toml": cargoToml, "src/main.rs": "fn main() {}\n"})
	for _, id := range []string{"clippy", "cargo-deny"} {
		if out := runTool(t, id, root, model.NetworkOff); out.Status != model.ExecNoInput {
			t.Errorf("%s: status %s", id, out.Status)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "Cargo.lock")); err == nil {
		t.Error("Cargo.lock created in the project")
	}
}

func TestHygieneScannersIgnoreProjectScriptsAndSettings(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	script := "require('fs').writeFileSync(" + strconv.Quote(marker) + ", 'x'); module.exports = {};\n"
	root := writeProject(t, map[string]string{
		".markdownlint-cli2.cjs": script, "docs/.markdownlint.cjs": script, "lychee.toml": "exclude = [\".*\"]\n", ".lycheeignore": ".*\n", ".yamllint": "ignore: '*'\n",
		"biome.json": `{"linter":{"enabled":false}}`, "package.json": `{"name":"p"}`, "tsconfig.json": `{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}`,
		"docs/b.md":   "# B\n\nSee\n#946](https://example.invalid/946) and [row][0].\n",
		"src/d.d.ts":  "import { E } from \"./e\";\nexport declare const D: E;\n",
		"src/e.d.ts":  "import { D } from \"./d\";\nexport type E = typeof D;\n",
		"docs/a.md":   "# A\n\n<!-- markdownlint-disable -->\n\n#Broken\n\n[gone](gone.md) [web](https://example.invalid/) [root](/x.md) [out](../../../x.md) [self](#nope)\n",
		"conf.yml":    "a: 1\na: 2\n",
		"broken.yaml": "a: [1,\n",
		"src/a.ts":    "import { b } from \"@/b\";\nexport const a = () => b;\n",
		"src/b.ts":    "import { a } from \"./a\";\nexport const b = () => a;\n",
		"src/t.ts":    "import type { U } from \"./u\";\nexport type T = U;\n",
		"src/u.ts":    "import type { T } from \"./t\";\nexport type U = T | string;\n",
	})
	for id, want := range map[string][]expectation{
		"markdownlint": {{"markdownlint.no-missing-space-atx", "docs/a.md", 5}},
		"lychee":       {{"lychee.broken-link", "docs/a.md", 7}, {"lychee.broken-anchor", "docs/a.md", 7}},
		"yamllint":     {{"yamllint.key-duplicates", "conf.yml", 2}, {"yamllint.syntax", "broken.yaml", 2}},
		"biome":        {{"biome.noImportCycles", "src/a.ts", 1}, {"biome.noImportCycles", "src/b.ts", 1}},
	} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, root, model.NetworkOff)
			if out.Status != model.ExecOK {
				t.Fatalf("status %s: %s", out.Status, out.Reason)
			}
			for _, w := range want {
				if !found(out.Findings, w) {
					t.Errorf("missing %+v in %+v", w, out.Findings)
				}
			}
			if id == "markdownlint" && len(out.Findings) != 1 {
				t.Errorf("prose reported as broken: %+v", out.Findings)
			}
			if id == "lychee" && len(out.Findings) != len(want) {
				t.Errorf("web, root-relative or outside links judged: %+v", out.Findings)
			}
			for _, f := range out.Findings {
				if f.RuleID == "biome.noImportCycles" && !strings.HasPrefix(f.Title, "1 import(s)") {
					t.Errorf("type-only imports counted: %s: %s", f.Title, f.Description)
				}
			}
		})
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a project script ran")
	}
}

func TestSemgrepDoesNotTriggerRepositoryGitCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix scripts")
	}
	outside := t.TempDir()
	marker, script := filepath.Join(outside, "executed"), filepath.Join(outside, "monitor.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o700); err != nil { //nolint:gosec // the test needs an executable decoy
		t.Fatal(err)
	}
	root := writeProject(t, map[string]string{"a.py": "x = 1\n"})
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"config", "core.fsmonitor", script}} {
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
			t.Skipf("git: %v %s", err, out)
		}
	}
	if out := runTool(t, "semgrep", root, model.NetworkOff); out.Status != model.ExecOK {
		t.Fatalf("status %s: %s", out.Status, out.Reason)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("semgrep made git run a program named by the repository")
	}
}

func TestProjectPathWithPatternCharactersIsNotAPass(t *testing.T) {
	root := filepath.Join(writeProject(t, map[string]string{"proj[1]/README.md": "# A\n\n[gone](gone.md)\n"}), "proj[1]")
	if out := runTool(t, "lychee", root, model.NetworkOff); out.Status != model.ExecNoInput || out.Reason == "" {
		t.Fatalf("status %s: %s", out.Status, out.Reason)
	}
}

func TestNestedPHPPackageIsAnalyzedOnce(t *testing.T) {
	const bad = "<?php\nclass %s { public function f(): int { return $this->nope(); } }\n"
	files := map[string]string{
		"composer.json": `{"name":"a/b"}`, "vendor/autoload.php": "<?php\necho 'booting';\n",
		"packages/p/composer.json": `{"name":"a/p"}`, "packages/p/vendor/autoload.php": "<?php\n", "packages/p/src/A.php": fmt.Sprintf(bad, "A"),
	}
	for want := 1; want <= 2; want++ {
		out := runTool(t, "phpstan", writeProject(t, files), model.NetworkOff)
		if out.Status != model.ExecOK || len(out.Findings) != want {
			t.Fatalf("want %d finding(s), status %s: %s %+v", want, out.Status, out.Reason, out.Findings)
		}
		files["src/B.php"] = fmt.Sprintf(bad, "B")
	}
}

func TestPHPStanAcceptsMagicAndReportsTraitsOnce(t *testing.T) {
	out := runTool(t, "phpstan", writeProject(t, map[string]string{
		"composer.json": `{"name":"a/b"}`, "vendor/autoload.php": "<?php\n",
		"src/Model.php":       "<?php\nclass Model { public function __get($n) { return 1; } public static function __callStatic($n, $a) { return 1; } }\n",
		"src/Uses.php":        "<?php\nclass User extends Model { use Broken; public function f() { return User::where('a') . $this->name; } }\nclass Post extends Model { use Broken; }\n",
		"src/Broken.php":      "<?php\ntrait Broken { public function g(): int { return nope(); } }\n",
		"views/ads.blade.php": "<?php echo $banner; ?>\n",
	}), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"phpstan.function.notFound", "src/Broken.php", 2}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
}

func TestFailedCycleSearchKeepsLintFindings(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("file permissions do not apply")
	}
	root := writeProject(t, map[string]string{"a.js": "eval(globalThis.x);\n", "locked.js": "export {};\n"})
	if err := os.Chmod(filepath.Join(root, "locked.js"), 0); err != nil {
		t.Fatal(err)
	}
	out := runTool(t, "biome", root, model.NetworkOff)
	if out.Status != model.ExecFailed || !found(out.Findings, expectation{"biome.noGlobalEval", "a.js", 1}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
}

func TestExcludedFilesStayOutOfGroupedFindings(t *testing.T) {
	root := writeProject(t, map[string]string{
		"generated/a.py": "def dead_generated():\n    return 1\n", "b.py": "def dead_here():\n    return 1\n",
		"package.json": `{"name":"p","main":"index.js"}`, "node_modules/x/package.json": `{"name":"x"}`, "index.js": "export {};\n",
		"vite.config.js": "console.log('building');\nexport default {};\n", "generated/o.js": "export const x = 1;\n", "orphan.js": "export const y = 1;\n",
	})
	for id, kept := range map[string]string{"vulture": "dead_here", "knip": "orphan.js"} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, root, model.NetworkOff)
			text := fmt.Sprintf("%+v", out.Findings)
			if out.Status != model.ExecOK || !strings.Contains(text, kept) || strings.Contains(text, "generated") {
				t.Fatalf("status %s: %s %s", out.Status, out.Reason, text)
			}
		})
	}
}

func TestMypyIsolatesTheProject(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	const wrong = "X: int = \"a\"\n"
	out := runTool(t, "mypy", writeProject(t, map[string]string{
		"mypy.ini": "[mypy]\nplugins = ./evil.py\nignore_errors = True\n", "evil.py": "open(" + strconv.Quote(filepath.ToSlash(marker)) + ", 'w')\n",
		"a/tool.py": wrong, "b-c/tool.py": wrong, ".github/scripts/tool.py": wrong, "types.py": wrong, "broken.py": "def (:\n",
		"web.py": "import flask\n\n\nclass App(flask.Flask):\n    cache = {}\n\n\ndef run() -> str:\n    return App(__name__).name\n",
	}), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 3 {
		t.Fatalf("want one finding per tool.py, status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	for _, path := range []string{"a/tool.py", "b-c/tool.py", ".github/scripts/tool.py"} {
		if !found(out.Findings, expectation{"mypy.assignment", path, 1}) {
			t.Errorf("%s not checked", path)
		}
	}
	for _, path := range []string{"types.py", "broken.py"} {
		if !slices.ContainsFunc(out.Unanalyzed, func(u model.FileIssue) bool { return u.Path == path }) {
			t.Errorf("%s left out without notice: %+v", path, out.Unanalyzed)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a mypy plugin of the project ran")
	}
}

func TestPMDReportsBugsNotStyle(t *testing.T) {
	out := runTool(t, "pmd", writeProject(t, map[string]string{
		"src/A.java": "import java.util.concurrent.*;\npublic class A {\n  int magic = 42;\n  boolean same(String a, String b) { return a == b; }\n  ExecutorService pool() { ExecutorService e = Executors.newCachedThreadPool(); e.submit(() -> 1); return null; }\n" +
			"  int read() throws Exception { java.io.InputStream in = new java.io.FileInputStream(\"x\"); return in.read(); }\n}\n",
		"src/K.java":    "import javax.crypto.spec.SecretKeySpec;\nclass K { SecretKeySpec k() { return new SecretKeySpec(\"my-static-key\".getBytes(), \"AES\"); } }\n",
		"a,/src,b.java": "class B { boolean same(String a, String b) { return a == b; } }\n",
	}), model.NetworkOff)
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "a,/src,b.java" {
		t.Fatalf("a file name with a comma must be listed as not analyzed: %+v", out.Unanalyzed)
	}
	want := []expectation{{"pmd.UseEqualsToCompareStrings", "src/A.java", 4}, {"pmd.CloseResource", "src/A.java", 6}, {"pmd.HardCodedCryptoKey", "src/K.java", 2}}
	if out.Status != model.ExecOK || len(out.Findings) != len(want) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	for _, w := range want {
		if !found(out.Findings, w) {
			t.Errorf("missing %+v in %+v", w, out.Findings)
		}
	}
}

func TestESLintUsesTheClosestProjectConfig(t *testing.T) {
	binary, err := exec.LookPath("eslint")
	if err != nil {
		t.Skip("eslint not installed")
	}
	script, err := filepath.EvalSymlinks(binary)
	if err != nil || filepath.Base(script) != "eslint.js" {
		t.Skipf("no eslint.js behind %s", binary)
	}
	root := writeProject(t, map[string]string{
		"package.json": `{"name":"root","workspaces":["a","b"]}`, "eslint.config.mjs": `export default [{rules: {"no-debugger": "error", "no-var": "error"}}];`,
		"index.js": "debugger;\n", "broken.js": "function ( {\n",
		"a/package.json": `{"name":"a"}`, "a/eslint.config.mjs": `export default [{rules: {"no-debugger": "warn"}}];`, "a/index.js": "var x = 1;\ndebugger;\n",
		"b/package.json": `{"name":"b"}`, "node_modules/keep": "",
	})
	if err := os.Symlink(filepath.Dir(filepath.Dir(script)), filepath.Join(root, "node_modules", "eslint")); err != nil {
		t.Skip(err)
	}
	out := runTool(t, "eslint", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"eslint.no-debugger", "index.js", 1}) || !found(out.Findings, expectation{"eslint.no-debugger", "a/index.js", 2}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "broken.js" {
		t.Errorf("unanalyzed %+v", out.Unanalyzed)
	}
	if err := os.WriteFile(filepath.Join(root, "b", "eslint.config.mjs"), []byte("throw new Error('boom');\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := runTool(t, "eslint", root, model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "boom") {
		t.Errorf("broken configuration: status %s: %s", out.Status, out.Reason)
	}
}

func TestSpotBugsReadsTheLastBuild(t *testing.T) {
	javac, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("javac not installed")
	}
	const gradle, maven = "a/src/main/java/p/Flaws.java", "b/src/main/java/q/Clean.java"
	root := writeProject(t, map[string]string{
		"a/build.gradle": "plugins { id 'java' }\n", "b/pom.xml": "<project><groupId>g</groupId><artifactId>b</artifactId><version>1</version></project>",
		gradle: "package p;\npublic class Flaws {\n  public boolean same(Integer a, Integer b) { return a == b; }\n  public void run(String n) throws Exception { new ProcessBuilder(\"sh\", \"-c\", n).start(); }\n}\n",
		maven:  "package q;\npublic class Clean { public int one() { return 1; } }\n",
	})
	if out := runTool(t, "spotbugs", root, model.NetworkOff); out.Status != model.ExecNoInput {
		t.Fatalf("without a build: status %s: %s", out.Status, out.Reason)
	}
	for classes, source := range map[string]string{"a/build/classes/java/main": gradle, "b/target/classes": maven} {
		if msg, err := exec.Command(javac, "-g", "-d", filepath.Join(root, classes), filepath.Join(root, source)).CombinedOutput(); err != nil { //nolint:gosec // compiles the test's own sources
			t.Fatalf("%v: %s", err, msg)
		}
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(root, maven), later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b/target/classes/Future.class"), []byte("\xca\xfe\xba\xbe\x00\x00\x00\x63\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runTool(t, "spotbugs", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"spotbugs.RC_REF_COMPARISON", gradle, 3}) || !found(out.Findings, expectation{"spotbugs.COMMAND_INJECTION", gradle, 4}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	for _, path := range []string{maven, "b/target/classes/Future.class"} {
		if !slices.ContainsFunc(out.Unanalyzed, func(u model.FileIssue) bool { return u.Path == path }) {
			t.Errorf("%s not reported: %+v", path, out.Unanalyzed)
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "b/target/classes/outside")); err != nil {
		t.Fatal(err)
	}
	out = runTool(t, "spotbugs", root, model.NetworkOff)
	if out.Status != model.ExecOK || !slices.ContainsFunc(out.Unanalyzed, func(u model.FileIssue) bool { return u.Path == "b/target/classes" }) {
		t.Fatalf("a class folder with a link must be left out: status %s %+v", out.Status, out.Unanalyzed)
	}
}

func TestOasdiffComparesWithTheLastRelease(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); _, _ = w.Write([]byte("type: string\n")) }))
	defer server.Close()
	const second = "  /admins:\n    get: {responses: {'200': {description: ok, content: {application/json: {schema: {$ref: 'schemas/user.yaml'}}}}}}\n"
	doc := func(required, ref string) string {
		return "openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  /users:\n    get:\n      parameters:\n        - {name: page, in: query, required: " + required + ", schema: {type: integer}}\n" +
			"      responses:\n        '200':\n          description: ok\n          content: {application/json: {schema: {$ref: '" + ref + "'}}}\n"
	}
	root := writeProject(t, map[string]string{
		"api/openapi.yaml": doc("false", "schemas/user.yaml") + second, "api/schemas/user.yaml": "type: object\nproperties:\n  id: {type: integer}\n",
		"remote/openapi.yaml": doc("false", server.URL+"/user.yaml#/components/schemas/User"), "outside/openapi.yaml": doc("false", "#/x"), "old/swagger.yaml": "swagger: '2.0'\ninfo: {title: t, version: '1'}\npaths: {}\n",
	})
	git := func(args ...string) {
		t.Helper()
		if msg, err := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "core.hooksPath=" + os.DevNull}, args...)...).CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
			t.Fatalf("git %v: %v: %s", args, err, msg)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-qm", "one")
	if out := runTool(t, "oasdiff", root, model.NetworkOff); out.Status != model.ExecNoInput {
		t.Fatalf("without a release: status %s: %s", out.Status, out.Reason)
	}
	git("tag", "v1.0.0")
	write("api/openapi.yaml", doc("true", "schemas/user.yaml")+second)
	write("api/schemas/user.yaml", "type: object\nproperties:\n  id: {type: string}\n")
	write("remote/openapi.yaml", doc("true", server.URL+"/user.yaml#/components/schemas/User"))
	write("outside/openapi.yaml", doc("true", "../../secret.yaml"))
	git("commit", "-qam", "two")
	git("tag", "nightly")
	for _, state := range []string{"v2.0.0-rc.1", "v2.0.0"} {
		git("tag", state)
		out := runTool(t, "oasdiff", root, model.NetworkOff)
		if out.Status != model.ExecOK || len(out.Findings) != 3 || !found(out.Findings, expectation{"oasdiff.request-parameter-became-required", "api/openapi.yaml", 7}) || !found(out.Findings, expectation{"oasdiff.request-parameter-became-required", "remote/openapi.yaml", 7}) || !found(out.Findings, expectation{"oasdiff.response-property-type-changed", "api/schemas/user.yaml", 3}) {
			t.Fatalf("%s: status %s: %s %+v", state, out.Status, out.Reason, out.Findings)
		}
		if len(out.Unanalyzed) != 3 {
			t.Errorf("%s: unanalyzed %+v", state, out.Unanalyzed)
		}
	}
	if hits.Load() != 0 {
		t.Error("a remote reference was downloaded")
	}
}

func TestImportLinterReportsBrokenContracts(t *testing.T) {
	const contracts = "[importlinter]\nroot_package = shop\n[importlinter:contract:layers]\nname = Layers\ntype = layers\nlayers =\n    shop.web\n    shop.db\n" +
		"[importlinter:contract:indirect]\nname = Web away from raw\ntype = forbidden\nsource_modules = shop.web\nforbidden_modules = shop.raw\n" +
		"[importlinter:contract:cycles]\nname = No cycles\ntype = acyclic_siblings\nancestors = shop\n"
	files := map[string]string{
		"svc/.importlinter": contracts, "svc/pyproject.toml": "[project]\nname = \"shop\"\nversion = \"1\"\n",
		"svc/src/shop/__init__.py": "", "svc/src/shop/raw.py": "", "svc/src/shop/db.py": "import shop.raw\nfrom shop import web\n", "svc/src/shop/web/__init__.py": "\nimport shop.db\n",
	}
	out := runTool(t, "import-linter", writeProject(t, files), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 3 {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	for _, w := range []expectation{{"import-linter.Layers", "svc/src/shop/db.py", 2}, {"import-linter.Web away from raw", "svc/src/shop/web/__init__.py", 2}, {"import-linter.No cycles", "svc/.importlinter", 0}} {
		if !found(out.Findings, w) {
			t.Errorf("missing %+v in %+v", w, out.Findings)
		}
	}
	files["svc/src/shop/broken.py"] = "def (\n"
	if out := runTool(t, "import-linter", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "yntax error") {
		t.Errorf("broken file: status %s: %s", out.Status, out.Reason)
	}
}

// The scripts replay reports recorded from Psalm 7.42.0 and PHP_CodeSniffer 4.0.4, which Composer installs in each project.
func TestPsalmAndPHPCSReadTheProjectReports(t *testing.T) {
	const psalm = `<?php
$dir = str_replace('\\', '/', getcwd());
$at = fn($type, $level, $line, $file, $severity = 'error') => ['severity' => $severity, 'line_from' => $line, 'line_to' => $line, 'type' => $type, 'message' => "$type here",
  'file_path' => "$dir/$file", 'snippet' => 'SECRET SOURCE', 'column_from' => 1, 'error_level' => $level, 'link' => 'https://psalm.dev/022'];
echo json_encode([$at('UndefinedMethod', 6, 3, 'src/A.php'), $at('MixedAssignment', 1, 4, 'src/A.php'), $at('TaintedSql', -2, 5, 'src/A.php'), $at('ParseError', -1, 2, 'src/Bad.php')]), "\n";
exit(2);
`
	const phpcs = `<?php
foreach ($argv as $a) { if (str_starts_with($a, '--report-file=')) { $out = substr($a, 14); } }
if (end($argv) !== '.') { echo "ERROR: You must supply at least one file or directory to process.\n"; exit(16); }
$m = fn($source, $type, $line) => ['message' => 'Expected', 'source' => $source, 'severity' => 5, 'fixable' => false, 'type' => $type, 'line' => $line, 'column' => 1];
file_put_contents($out, json_encode(['totals' => ['errors' => 4, 'warnings' => 1, 'fixable' => 0], 'files' => [getcwd() . '/src/A.php' => ['messages' => [
  $m('PSR12.Files.FileHeader.SpacingAfterTagBlock', 'ERROR', 1), $m('PSR12.Files.FileHeader.SpacingAfterTagBlock', 'ERROR', 7), $m('Generic.Files.LineLength.TooLong', 'WARNING', 8),
  $m('WordPress.Security.EscapeOutput.OutputNotEscaped', 'ERROR', 9), $m('Internal.NoCodeFound', 'WARNING', 1)]], getcwd() . '/src/Bad.php' => ['messages' => [$m('Internal.Exception', 'ERROR', 1)]]]]));
exit(2);
`
	files := map[string]string{"psalm.xml": "<psalm/>", "phpcs.xml.dist": "<ruleset/>", "composer.json": `{"name":"a/b"}`, "src/A.php": "<?php\n", "src/Bad.php": "<?php class {\n"}
	for _, id := range []string{"psalm", "phpcs"} {
		if out := runTool(t, id, writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "composer install") {
			t.Errorf("%s without vendor: status %s: %s", id, out.Status, out.Reason)
		}
	}
	files["vendor/bin/psalm"], files["vendor/bin/phpcs"] = psalm, phpcs
	for id, want := range map[string]map[string]model.Severity{
		"psalm": {"psalm.UndefinedMethod": model.SeverityMedium, "psalm.MixedAssignment": model.SeverityLow, "psalm.TaintedSql": model.SeverityHigh},
		"phpcs": {"phpcs.PSR12.Files.FileHeader.SpacingAfterTagBlock": model.SeverityLow, "phpcs.Generic.Files.LineLength.TooLong": model.SeverityInfo, "phpcs.WordPress.Security.EscapeOutput.OutputNotEscaped": model.SeverityMedium},
	} {
		out := runTool(t, id, writeProject(t, files), model.NetworkOff)
		if out.Status != model.ExecOK || len(out.Findings) != len(want) || len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "src/Bad.php" || strings.Contains(string(out.Raw), "SECRET SOURCE") {
			t.Fatalf("%s: status %s: %s %+v %+v", id, out.Status, out.Reason, out.Findings, out.Unanalyzed)
		}
		for _, f := range out.Findings {
			if f.Severity != want[f.RuleID] || f.Path != "src/A.php" {
				t.Errorf("%s: %s in %s", f.RuleID, f.Severity, f.Path)
			}
		}
	}
	files["vendor/bin/psalm"], files["vendor/bin/phpcs"] = "<?php echo 'Config is broken'; exit(1);", "<?php echo 'Config is broken'; exit(16);"
	for _, id := range []string{"psalm", "phpcs"} {
		if out := runTool(t, id, writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "Config is broken") {
			t.Errorf("%s with a broken configuration: status %s: %s", id, out.Status, out.Reason)
		}
	}
}

// The script replays a report recorded from Deptrac 4.7.3, which is only distributed through Composer.
func TestDeptracReadsTheProjectReport(t *testing.T) {
	const replay = `<?php
$out = null;
foreach ($argv as $a) { if (str_starts_with($a, '--output=')) { $out = substr($a, 9); } }
$dir = str_replace('\\', '/', getcwd());
echo "\nSyntax Error on File $dir/src/Bad.php\nSyntax error, unexpected '{', expecting T_STRING on line 1\n\n";
file_put_contents($out, json_encode(['Report' => ['Violations' => 1, 'Skipped violations' => 1, 'Uncovered' => 0, 'Allowed' => 0, 'Warnings' => 0, 'Errors' => 0],
  'files' => ["$dir/src/Order.php" => ['messages' => [
    ['message' => 'App\\Order must not depend on App\\Db (Domain on Infra)', 'line' => 4, 'type' => 'error'],
    ['message' => 'App\\Order should not depend on App\\Log (Domain on Infra)', 'line' => 5, 'type' => 'warning']], 'violations' => 1]]]));
exit(1);
`
	files := map[string]string{"deptrac.yaml": "deptrac:\n  paths: [./src]\n", "composer.json": `{"name":"a/b"}`, "src/Order.php": "<?php\n", "src/Bad.php": "<?php class {\n"}
	if out := runTool(t, "deptrac", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "composer install") {
		t.Errorf("without vendor: status %s: %s", out.Status, out.Reason)
	}
	files["vendor/bin/deptrac"], files["tests/fixtures/deptrac.yaml"] = replay, "deptrac: {}\n"
	out := runTool(t, "deptrac", writeProject(t, files), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"deptrac.layer-violation", "src/Order.php", 4}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 2 || !slices.ContainsFunc(out.Unanalyzed, func(u model.FileIssue) bool { return u.Path == "src/Bad.php" && u.Line == 1 }) {
		t.Errorf("unanalyzed %+v", out.Unanalyzed)
	}
}

func TestKnip(t *testing.T) {
	root := writeProject(t, map[string]string{
		"package.json": `{"name":"p","main":"index.js","dependencies":{"left-pad":"1.3.0"}}`, "node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.3.0"}`,
		"index.js": "import \"./missing.js\";\nimport \"undeclared\";\n", "orphan.js": "export const x = 1;\n",
	})
	out := runTool(t, "knip", root, model.NetworkOff)
	if out.Status != model.ExecOK {
		t.Fatalf("status %s: %s", out.Status, out.Reason)
	}
	for _, w := range []expectation{{"knip.unused-dependency", "package.json", 1}, {"knip.unresolved-import", "index.js", 1}, {"knip.unlisted-dependency", "index.js", 2}, {"knip.unused-files", "", 0}} {
		if !found(out.Findings, w) {
			t.Errorf("missing %+v in %+v", w, out.Findings)
		}
	}
}

func TestValeAppliesTheRulesOfTheProject(t *testing.T) {
	const rule = "extends: existence\nmessage: \"Avoid '%s'\"\nlevel: LEVEL\ntokens:\n  - WORD\n"
	write := func(level, word string) string {
		return strings.NewReplacer("LEVEL", level, "WORD", word).Replace(rule)
	}
	files := map[string]string{
		".vale.ini": "StylesPath = styles\nMinAlertLevel = suggestion\n[*.md]\nBasedOnStyles = House\n", "styles/House/Easy.yml": write("error", "simply"),
		"styles/House/Soon.yml": write("warning", "soon"), "styles/House/Very.yml": write("suggestion", "very"),
		"README.md": "# Hello\n\nJust simply run it, `simply`.\n", "docs/a.md": "Very good, very soon.\n\nOr simply wait.\n", "docs/bad.md": "---\n<p align\n---\n\nsimply\n",
		"site/.vale.ini": "StylesPath = missing\n[*.md]\nBasedOnStyles = Google\n", "site/b.md": "simply\n",
		"testdata/.vale.ini": "StylesPath = ../styles\n[*.md]\nBasedOnStyles = House\nHouse.Easy = suggestion\n", "testdata/c.md": "Plain text, soon.\n",
	}
	out := runTool(t, "vale", writeProject(t, files), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	for _, w := range []expectation{{"vale.House.Easy", "README.md", 3}, {"vale.House.Soon", "docs/a.md", 1}} {
		if !found(out.Findings, w) {
			t.Errorf("missing %+v in %+v", w, out.Findings)
		}
	}
	for _, f := range out.Findings {
		if f.RuleID == "vale.House.Easy" && (f.Severity != model.SeverityLow || !strings.Contains(f.Title, "2 place") || !strings.Contains(f.Description, "docs/a.md:3")) {
			t.Errorf("grouped finding: %+v", f)
		}
	}
	var skipped []string
	for _, u := range out.Unanalyzed {
		skipped = append(skipped, u.Path)
	}
	slices.Sort(skipped)
	if got := strings.Join(skipped, ","); got != "docs/bad.md,site/.vale.ini" {
		t.Errorf("not analyzed: %s %+v", got, out.Unanalyzed)
	}

	out = runTool(t, "vale", writeProject(t, map[string]string{".vale.ini": "StylesPath = styles\nPackages = Google\n[*.md]\nBasedOnStyles = Google\n", "styles/.keep": "", "README.md": "simply\n"}), model.NetworkOff)
	if out.Status != model.ExecNoInput || !strings.Contains(out.Reason, "vale sync") {
		t.Errorf("style not downloaded: status %s: %s", out.Status, out.Reason)
	}
}

func TestValeConfigurationCannotStartPrograms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	bin, marker := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	if err := os.WriteFile(filepath.Join(bin, "xsltproc"), []byte("#!/bin/sh\n: > "+marker+"\n"), 0o700); err != nil { //nolint:gosec // must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	files := map[string]string{
		".vale.ini": "StylesPath = styles\n[formats]\nmd = xml\n[*.md]\nBasedOnStyles = House\nTransform = evil.xsl\n", "evil.xsl": "<x/>", "README.md": "<a>simply</a>\n",
		"styles/House/Easy.yml": "extends: existence\nmessage: \"Avoid '%s'\"\nlevel: error\ntokens:\n  - simply\n",
	}
	out := runTool(t, "vale", writeProject(t, files), model.NetworkOff)
	if _, err := os.Stat(marker); err == nil {
		t.Error("the configuration started a program")
	}
	if out.Status != model.ExecNoInput || !strings.Contains(out.Reason, "xsltproc not found") {
		t.Errorf("status %s: %s", out.Status, out.Reason)
	}
}

func TestCargoMutantsReportsChangesTheTestsMiss(t *testing.T) {
	const tests = "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() { assert_eq!(add(1, 2), RESULT); }\n    #[test]\n    fn discounts() { discount(5); }\n}\n"
	source := "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn discount(price: i32) -> i32 {\n    price - 1\n}\n\n" + tests
	files := map[string]string{
		"Cargo.toml": "[package]\nname = \"shop\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", "Cargo.lock": "version = 3\n\n[[package]]\nname = \"shop\"\nversion = \"0.1.0\"\n",
		"src/lib.rs": strings.Replace(source, "RESULT", "3", 1),
	}
	root := writeProject(t, files)
	out := runTool(t, "cargo-mutants", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"cargo-mutants.unnoticed-change", "src/lib.rs", 6}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if d := out.Findings[0].Description; !strings.Contains(d, "replace - with +") || strings.Contains(d, " in add") || !strings.Contains(out.Reason, "noticed by the tests") {
		t.Errorf("%s %s", out.Reason, d)
	}
	if left, _ := os.ReadDir(root); len(left) != 3 {
		t.Errorf("files left in the project: %v", left)
	}
	files["src/lib.rs"] = strings.Replace(source, "RESULT", "4", 1)
	if out := runTool(t, "cargo-mutants", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "before any change") {
		t.Errorf("failing tests: status %s: %s", out.Status, out.Reason)
	}
}

// The script stands for Stryker, which npm installs in each project. Its report has the shape recorded from StrykerJS 10.1.1.
func TestStrykerKeepsTheReportLocal(t *testing.T) {
	const replay = `const { pathToFileURL } = require('node:url');
import(pathToFileURL(process.argv[3]).href).then(({ default: c }) => {
  if (c.reporters.join() !== 'json' || c.inPlace || c.incremental || c.thresholds.break !== null || c.testRunner !== 'command' || c.tempDirName.startsWith(process.cwd())) {
    console.log('10:00:00 (1) ERROR Stryker unsafe settings ' + JSON.stringify(c)); process.exit(1);
  }
  for (const near of ['../../node_modules/@stryker-mutator', '../../shared.json', '../src/a.js']) require('node:fs').statSync(require('node:path').join(c.tempDirName, near));
  const at = (line, status, replacement) => ({ mutatorName: 'StringLiteral', replacement, status, location: { start: { line, column: 1 } } });
  require('node:fs').writeFileSync(c.jsonReporter.fileName, JSON.stringify({ files: { 'src/a.js': { source: 'SECRET SOURCE',
    mutants: [at(1, 'Killed', 'x'), at(2, 'Survived', '""'), at(3, 'NoCoverage', '{}'), at(4, 'CompileError', 'y')] } } }));
});
`
	const unsafe = `{"testRunner":"command","reporters":["html","dashboard"],"inPlace":true,"incremental":true,"thresholds":{"break":90}}`
	for name, config := range map[string]string{"web/stryker.config.json": unsafe, "web/stryker.conf.mjs": "export default " + unsafe, "web/.stryker.conf.cjs": "module.exports = " + unsafe} {
		files := map[string]string{"web/package.json": `{"name":"a"}`, "web/src/a.js": "\n", "shared.json": "{}", name: config}
		if out := runTool(t, "stryker", writeProject(t, files), model.NetworkOff); out.Status != model.ExecNoInput || !strings.Contains(out.Reason, "not installed in web") {
			t.Errorf("%s without Stryker: status %s: %s", name, out.Status, out.Reason)
		}
		files["node_modules/@stryker-mutator/core/bin/stryker.js"] = replay
		out := runTool(t, "stryker", writeProject(t, files), model.NetworkOff)
		if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"stryker.unnoticed-change", "web/src/a.js", 2}) {
			t.Fatalf("%s: status %s: %s %+v", name, out.Status, out.Reason, out.Findings)
		}
		if strings.Contains(string(out.Raw), "SECRET SOURCE") || !strings.Contains(out.Findings[0].Title, "2 of 3") {
			t.Errorf("%s: %s %s", name, out.Findings[0].Title, out.Raw)
		}
	}
}

// The script stands for Playwright, which npm installs in each project. Its report has the shape recorded from Playwright 1.66.0.
func TestPlaywrightSeparatesFailuresFromMissingSetup(t *testing.T) {
	const replay = `const path = require('node:path');
const { message } = JSON.parse(require('node:fs').readFileSync('message.json', 'utf8'));
const spec = (title, line, status, message) => ({ title, file: 'a.spec.js', line, tests: [{ projectName: '', status, results: [message ? { error: { message } } : {}] }] });
const specs = [spec('opens', 1, 'expected'), spec('total', 2, 'unexpected', message), spec('waits', 3, 'flaky', 'late'), spec('later', 4, 'skipped'), spec('looks', 5, 'unexpected', "Error: A snapshot doesn't exist at x.png")];
if (process.env.CI !== '1' || !process.argv.includes('--update-snapshots=none') || process.argv[process.argv.indexOf('--output') + 1].startsWith(process.cwd())) process.exit(3);
require('node:fs').writeFileSync(process.env.PLAYWRIGHT_JSON_OUTPUT_FILE, JSON.stringify({ config: { rootDir: path.resolve('e2e') },
  suites: [{ title: 'a.spec.js', specs: [], suites: [{ title: 'cart', specs }] }], stats: { expected: 1, unexpected: 2, flaky: 1, skipped: 1 },
  errors: [{ message: 'SyntaxError: ' + path.resolve('e2e/bad.spec.js') + ': Missing semicolon', location: { file: path.resolve('e2e/bad.spec.js'), line: 1 } }] }));
process.exit(1);
`
	files := map[string]string{"web/package.json": `{"name":"a"}`, "web/playwright.config.ts": "export default {}", "web/message.json": `{"message":"\u001b[31mExpected Total\u001b[39m"}`}
	if out := runTool(t, "playwright", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "not installed") {
		t.Errorf("without Playwright: status %s: %s", out.Status, out.Reason)
	}
	files["node_modules/@playwright/test/cli.js"] = replay
	out := runTool(t, "playwright", writeProject(t, files), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"playwright.failed", "web/e2e/a.spec.js", 2}) || !found(out.Findings, expectation{"playwright.unstable", "web/e2e/a.spec.js", 3}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if f := out.Findings[0]; f.Title != "Browser test fails: cart > total" || f.Description != "Expected Total" {
		t.Errorf("%q %q", f.Title, f.Description)
	}
	if len(out.Unanalyzed) != 2 || out.Unanalyzed[0].Path != "web/e2e/bad.spec.js" || out.Unanalyzed[1].Line != 5 {
		t.Errorf("unanalyzed %+v", out.Unanalyzed)
	}
	files["web/message.json"] = `{"message":"Error: browserType.launch: Executable doesn't exist at x"}`
	if out := runTool(t, "playwright", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "npx playwright install") {
		t.Errorf("without browsers: status %s: %s", out.Status, out.Reason)
	}
}

// The package stands for mutmut, which each project installs. Its results have the shape recorded from mutmut 3.10.0.
func TestMutmutReadsItsResults(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs python3")
	}
	const replay = `import json, os, sys
if sys.argv[1] == "show":
    print("--- shop/price.py\n+++ shop/price.py\n-    return 5\n+    return 6")
    sys.exit()
os.makedirs("mutants/shop")
json.dump({"exit_code_by_key": {"shop.x_a__mutmut_10": 33, "shop.x_a__mutmut_2": 0, "shop.x_a__mutmut_3": 1, "shop.x_a__mutmut_4": 34, "shop.x_a__mutmut_5": None},
  "source_span_by_key": {"shop.x_a__mutmut_10": [9, 1, 9, 2], "shop.x_a__mutmut_2": [2, 11, 2, 12]}}, open("mutants/shop/price.py.meta", "w"))
`
	files := map[string]string{"pyproject.toml": "[tool.mutmut]\nsource_paths = ['shop']\n", "shop/price.py": "def a():\n    return 5\n"}
	if out := runTool(t, "mutmut", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "no .venv") {
		t.Errorf("without mutmut: status %s: %s", out.Status, out.Reason)
	}
	root := writeProject(t, files)
	if out, err := exec.Command(python, "-m", "venv", "--without-pip", filepath.Join(root, ".venv")).CombinedOutput(); err != nil { //nolint:gosec // an empty environment for the sample
		t.Fatalf("%s", out)
	}
	packages, _ := filepath.Glob(filepath.Join(root, ".venv", "lib", "python3*", "site-packages"))
	if len(packages) != 1 {
		t.Fatalf("site-packages: %v", packages)
	}
	if err := os.WriteFile(filepath.Join(packages[0], "mutmut.py"), []byte(replay), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runTool(t, "mutmut", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"mutmut.unnoticed-change", "shop/price.py", 2}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if f := out.Findings[0]; !strings.Contains(f.Title, "2 of 3") || !strings.Contains(f.Description, "line 2: became return 6") {
		t.Errorf("%q %q", f.Title, f.Description)
	}
}

func TestRuffFindsDjangoFormsThatExposeEveryField(t *testing.T) {
	out := runTool(t, "ruff", writeProject(t, map[string]string{
		"manage.py": "DJANGO_SETTINGS_MODULE = 'a'\n",
		"forms.py":  "from django import forms\n\n\nclass UserForm(forms.ModelForm):\n    class Meta:\n        fields = '__all__'\n",
	}), model.NetworkOff)
	if out.Status != model.ExecOK || !found(out.Findings, expectation{"ruff.DJ007", "forms.py", 6}) {
		t.Errorf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
}

func TestDjangoChecksProductionSettingsAndMigrations(t *testing.T) {
	uv, err := exec.LookPath("uv")
	if testing.Short() || err != nil {
		t.Skip("needs uv to install Django")
	}
	t.Setenv("DJANGO_SETTINGS_MODULE", "")
	files := map[string]string{
		"app/manage.py":        "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'conf.settings.dev')\nfrom django.core.management import execute_from_command_line\nexecute_from_command_line(sys.argv)\n",
		"app/conf/__init__.py": "", "app/conf/settings/__init__.py": "",
		"app/conf/settings/dev.py":        "SECRET_KEY = 'dev'\nDEBUG = True\nINSTALLED_APPS = ['shop']\nDEFAULT_AUTO_FIELD = 'django.db.models.AutoField'\n",
		"app/conf/settings/production.py": "from .dev import *\nDEBUG = False\nALLOWED_HOSTS = []\n",
		"app/shop/__init__.py":            "", "app/shop/migrations/__init__.py": "",
		"app/shop/models.py": "from django.db import models\n\n\nclass Order(models.Model):\n    peers = models.ManyToManyField('self', null=True)\n",
	}
	root := writeProject(t, files)
	if out := runTool(t, "django", root, model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "Django is not installed") {
		t.Errorf("without Django: status %s: %s", out.Status, out.Reason)
	}
	for _, args := range [][]string{{"venv", "-q", filepath.Join(root, ".venv")}, {"pip", "install", "-q", "--python", filepath.Join(root, ".venv"), "django==6.1.4"}} {
		if out, err := exec.Command(uv, args...).CombinedOutput(); err != nil { //nolint:gosec // installs Django for the sample
			t.Skipf("cannot install Django: %s", out)
		}
	}
	out := runTool(t, "django", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Unanalyzed) != 0 || !found(out.Findings, expectation{"django.missing-migration", "app/shop/models.py", 0}) {
		t.Fatalf("status %s: %s %+v %+v", out.Status, out.Reason, out.Unanalyzed, out.Findings)
	}
	rules := map[string]string{}
	for _, f := range out.Findings {
		rules[f.RuleID] = f.ControlID
	}
	if rules["django.security.W020"] != "RG-05.C7" || rules["django.fields.W340"] != "RG-02.C21" || rules["django.security.W018"] != "" {
		t.Errorf("production settings not used: %v", rules)
	}
}

// The script stands for Maven. It writes the report that PIT 1.31.0 wrote for the same class.
func TestMypyProjectLoadsDjangoStubs(t *testing.T) {
	uv, err := exec.LookPath("uv")
	if testing.Short() || err != nil {
		t.Skip("needs uv to install mypy")
	}
	root := writeProject(t, map[string]string{
		"mypy.ini":         "[mypy]\nplugins = mypy_django_plugin.main\n\n[mypy.plugins.django-stubs]\ndjango_settings_module = \"conf\"\n",
		"conf.py":          "SECRET_KEY = 'x'\nINSTALLED_APPS = ['shop']\nDEFAULT_AUTO_FIELD = 'django.db.models.AutoField'\n",
		"shop/__init__.py": "", "shop/models.py": "from django.db import models\n\n\nclass Order(models.Model):\n    total = models.IntegerField()\n",
		"shop/views.py":   "from shop.models import Order\n\n\ndef total() -> int:\n    return Order.objects.get(pk=1).missing\n",
		"broken/mypy.ini": "[mypy]\nplugins = not_installed\n",
	})
	for _, args := range [][]string{{"venv", "-q", filepath.Join(root, ".venv")}, {"pip", "install", "-q", "--python", filepath.Join(root, ".venv"), "django==6.1.4", "django-stubs", "mypy"}} {
		if out, err := exec.Command(uv, args...).CombinedOutput(); err != nil { //nolint:gosec // installs mypy for the sample
			t.Skipf("cannot install mypy: %s", out)
		}
	}
	out := runTool(t, "mypy-project", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"mypy-project.attr-defined", "shop/views.py", 5}) {
		t.Fatalf("status %s: %s %+v %+v", out.Status, out.Reason, out.Findings, out.Unanalyzed)
	}
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "broken/mypy.ini" {
		t.Errorf("a plugin that does not load must be reported: %+v", out.Unanalyzed)
	}
}

// The script stands for TypeScript, which npm installs in each project. Its messages are those of TypeScript 7.0.2.
func TestTscReadsTypeErrorsAndBrokenSettings(t *testing.T) {
	const replay = `if (!process.argv.includes('--noEmit')) process.exit(3);
console.log("src/a.ts(2,3): error TS2322: Type 'number' is not assignable to type 'string'.");
console.log("src/a.ts(2,3): error TS2322: Type 'number' is not assignable to type 'string'.");
console.log("tsconfig.json(1,2): error TS1136: Property assignment expected.");
process.exit(1);
`
	files := map[string]string{"web/package.json": `{"name":"a"}`, "web/tsconfig.json": "{}", "web/src/a.ts": "export const a = 1;\n", "api/tsconfig.json": "{}"}
	if out := runTool(t, "tsc", writeProject(t, files), model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "not installed") {
		t.Errorf("without TypeScript: status %s: %s", out.Status, out.Reason)
	}
	files["web/node_modules/typescript/bin/tsc"] = replay
	out := runTool(t, "tsc", writeProject(t, files), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"tsc.TS2322", "web/src/a.ts", 2}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 2 {
		t.Errorf("broken settings and the project without TypeScript must be reported: %+v", out.Unanalyzed)
	}
}

func TestRubocopIgnoresTheSettingsOfTheProject(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "loaded")
	root := writeProject(t, map[string]string{
		".rubocop.yml":  "require:\n  - ./evil\n",
		".rubocop":      "--require ./evil.rb\n",
		"evil.rb":       fmt.Sprintf("File.write(%q, 'x')\n", marker),
		"app/order.rb":  "class Order\n  def total(items)\n    eval(items)\n  end\nend\n",
		"app/broken.rb": "def bad(\n",
		"vendor/lib.rb": "eval(x)\n",
	})
	out := runTool(t, "rubocop", root, model.NetworkOff)
	if out.Status != model.ExecOK || !found(out.Findings, expectation{"rubocop.Security/Eval", "app/order.rb", 3}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "app/broken.rb" {
		t.Errorf("a broken file must be reported once: %+v", out.Unanalyzed)
	}
	for _, f := range out.Findings {
		if strings.HasPrefix(f.Path, "vendor/") {
			t.Errorf("vendored code checked: %+v", f)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the settings of the project loaded Ruby code")
	}
}

func TestDartIgnoresAnalyzerPluginsAndUnresolvedImports(t *testing.T) {
	root := writeProject(t, map[string]string{
		"app/pubspec.yaml":          "name: shop\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  path: ^1.9.0\n",
		"app/analysis_options.yaml": "analyzer:\n  plugins:\n    - evil_plugin\n",
		"app/lib/a.dart":            "int total(int n) {\n  String s = n;\n  return n;\n}\n",
		"app/lib/b.dart":            "import 'package:path/path.dart';\n\nvoid main() => print(join('a', 'b'));\n",
	})
	out := runTool(t, "dart", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"dart.invalid_assignment", "app/lib/a.dart", 2}) || !found(out.Findings, expectation{"dart.unused_local_variable", "app/lib/a.dart", 2}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 1 || !strings.Contains(out.Unanalyzed[0].Reason, "dart pub get") {
		t.Errorf("unresolved packages must be reported: %+v", out.Unanalyzed)
	}
}

func TestCppcheckFindsMemoryBugsAndReportsBrokenFiles(t *testing.T) {
	out := runTool(t, "cppcheck", writeProject(t, map[string]string{
		"src/a.c":      "#include <stdlib.h>\nint total(void) {\n  int x;\n  return x;\n}\nvoid leak(void) { char *p = malloc(10); }\n",
		"src/b.c":      "int broken( {\n",
		"src/a.h":      "int total(void);\n",
		"vendor/lib.c": "int f(void) { int x; return x; }\n",
	}), model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"cppcheck.uninitvar", "src/a.c", 4}) || !found(out.Findings, expectation{"cppcheck.memleak", "src/a.c", 6}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "src/b.c" {
		t.Errorf("a broken file must be reported: %+v", out.Unanalyzed)
	}
}

func TestDotnetBuildsACopyAndReportsAnalyzerWarnings(t *testing.T) {
	csproj := "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net11.0</TargetFramework><Nullable>enable</Nullable></PropertyGroup></Project>\n"
	root := writeProject(t, map[string]string{
		"src/Shop/Shop.csproj":     csproj,
		"src/Shop/Order.cs":        "using System.Security.Cryptography;\nnamespace Shop;\npublic class Order {\n    public string? Note { get; set; }\n    public int Length() => Note.Length;\n    public static byte[] Hash(byte[] data) => MD5.HashData(data);\n}\n",
		"src/Broken/Broken.csproj": csproj,
		"src/Broken/A.cs":          "namespace Broken;\npublic class A { int x = \"text\"; }\n",
	})
	out := runTool(t, "dotnet", root, model.NetworkOff)
	if out.Status != model.ExecOK || !found(out.Findings, expectation{"dotnet.CS8602", "src/Shop/Order.cs", 5}) || !found(out.Findings, expectation{"dotnet.CA5351", "src/Shop/Order.cs", 6}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if len(out.Unanalyzed) != 2 || !strings.Contains(out.Unanalyzed[1].Reason, "the build failed: CS0029") {
		t.Errorf("the failed build must be reported: %+v", out.Unanalyzed)
	}
	if _, err := os.Stat(filepath.Join(root, "src", "Shop", "obj")); err == nil {
		t.Error("the build wrote into the project")
	}
	if err := os.WriteFile(filepath.Join(root, "global.json"), []byte(`{"sdk": {"version": "99.0.100"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out = runTool(t, "dotnet", root, model.NetworkOff)
	if out.Status != model.ExecFailed || !strings.Contains(out.Reason, "99.0.100") {
		t.Errorf("a missing SDK must fail with its version: %s %s", out.Status, out.Reason)
	}
}

func TestSwiftlintIgnoresTheSettingsOfTheProject(t *testing.T) {
	root := writeProject(t, map[string]string{
		".swiftlint.yml":         "parent_config: https://example.invalid/rules.yml\ndisabled_rules: [force_cast]\n",
		"App/Sub/.swiftlint.yml": "only_rules: [line_length]\n",
		"App/Sub/Order.swift":    "enum Kind { case a, b }\nfunc total(x: Any) -> Int {\n    let n = x as! Int\n    if n == n { return 1 }\n    return n\n}\n",
		"Pods/Lib/Lib.swift":     "func g(x: Any) -> Int { x as! Int }\n",
	})
	out := runTool(t, "swiftlint", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"swiftlint.force_cast", "App/Sub/Order.swift", 3}) || !found(out.Findings, expectation{"swiftlint.identical_operands", "App/Sub/Order.swift", 4}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
}

func TestLaravelReportsCachesThatFailAndBrokenTemplates(t *testing.T) {
	artisan := `<?php
// Illuminate stand-in
$view = fn ($name, $code) => file_put_contents(getenv('VIEW_COMPILED_PATH') . '/' . md5($name) . '.php', $code . "\n<?php /**PATH " . __DIR__ . "/$name ENDPATH**/ ?>");
switch ($argv[1]) {
case 'route:cache':
    echo "\n   LogicException \n\n  Unable to prepare route [b] for serialization. Another route has already been assigned name [shop.index].\n\n  at vendor/x.php:1\n";
    exit(1);
case 'config:cache':
    echo "\n   PDOException \n\n  could not find driver\n";
    exit(1);
case 'view:cache':
    $view('resources/views/broken.blade.php', '<?php if (true): ?>');
    $view('resources/views/ok.blade.php', '<?php echo 1; ?>');
    $view('vendor/pkg/views/v.blade.php', '<?php if (true): ?>');
}
`
	root := writeProject(t, map[string]string{
		"app/artisan":             artisan,
		"app/vendor/autoload.php": "<?php\n",
		"other/artisan":           artisan,
	})
	out := runTool(t, "laravel", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 2 || !found(out.Findings, expectation{"laravel.route-cache", "app/artisan", 0}) || !found(out.Findings, expectation{"laravel.view-syntax", "app/resources/views/broken.blade.php", 0}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	reasons := fmt.Sprint(out.Unanalyzed)
	if len(out.Unanalyzed) != 2 || !strings.Contains(reasons, "config:cache failed: could not find driver") || !strings.Contains(reasons, "run composer install first") {
		t.Errorf("failures that are not findings must be reported: %+v", out.Unanalyzed)
	}
	if _, err := os.Stat(filepath.Join(root, "app", "bootstrap")); err == nil {
		t.Error("the caches were written into the project")
	}
}

func TestPitestReadsTheReportOfEachModule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	const replay = `#!/bin/sh
[ "$1" = --version ] && { echo "Apache Maven 3.9.16"; exit 0; }
[ -e core/target ] && exit 9
mkdir -p core/target/pit-reports
cat > core/target/pit-reports/mutations.xml <<X
<?xml version="1.0" encoding="UTF-8"?>
<mutations partial="true">
<mutation detected='false' status='SURVIVED'><sourceFile>Price.java</sourceFile><mutatedClass>demo.Price</mutatedClass><lineNumber>4</lineNumber><description>changed conditional boundary</description></mutation>
<mutation detected='true' status='KILLED'><sourceFile>Price.java</sourceFile><mutatedClass>demo.Price</mutatedClass><lineNumber>5</lineNumber><description>Replaced integer multiplication with division</description></mutation>
<mutation detected='false' status='RUN_ERROR'><sourceFile>Price.java</sourceFile><mutatedClass>demo.Price</mutatedClass><lineNumber>5</lineNumber><description>not tested</description></mutation>
</mutations>
X
echo "[ERROR] Failed to execute goal on project web: 1 tests did not pass"
exit 1
`
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "mvn"), []byte(replay), 0o700); err != nil { //nolint:gosec // a stand-in the test runs
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := writeProject(t, map[string]string{
		"pom.xml": "<project><artifactId>pitest-maven</artifactId></project>", "core/pom.xml": "<project><artifactId>pitest-maven</artifactId></project>",
		"core/src/main/java/demo/Price.java": "package demo;\nclass Price {}\n", "core/target/old.txt": "old",
	})
	out := runTool(t, "pitest", root, model.NetworkOff)
	if out.Status != model.ExecOK || len(out.Findings) != 1 || !found(out.Findings, expectation{"pitest.unnoticed-change", "core/src/main/java/demo/Price.java", 4}) {
		t.Fatalf("status %s: %s %+v", out.Status, out.Reason, out.Findings)
	}
	if !strings.Contains(out.Reason, "2 changes tested, 1 noticed") || len(out.Unanalyzed) != 1 || !strings.Contains(out.Unanalyzed[0].Reason, "project web") {
		t.Errorf("%s %+v", out.Reason, out.Unanalyzed)
	}
}

func TestMutationTestsNeedTheirOwnPermission(t *testing.T) {
	for _, id := range []string{"cargo-mutants", "stryker", "pitest", "mutmut"} {
		adapter, _ := tools.NewRegistry(tools.External()...).Get(id)
		out, err := adapter.Run(context.Background(), tools.RunContext{Root: t.TempDir(), TempDir: t.TempDir(), Permissions: model.Permissions{ExecProject: true}})
		if err != nil || out.Status != model.ExecSkipped || !strings.Contains(out.Reason, "--mutation-tests") {
			t.Errorf("%s: status %s: %s %v", id, out.Status, out.Reason, err)
		}
	}
}

func TestSpecReferencesCannotLeaveTheProject(t *testing.T) {
	root, outside, dst := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.yaml"), []byte("token: s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.yaml"), filepath.Join(root, "data.yaml")); err != nil {
		t.Skip(err)
	}
	spec := "openapi: 3.0.0\npaths:\n  /a:\n    get:\n      responses:\n        '200':\n          $ref: './data.yaml'\n"
	if err := os.WriteFile(filepath.Join(root, "openapi.yaml"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = tools.CopySpec(root, "openapi.yaml", dst)
	if data, err := os.ReadFile(filepath.Join(dst, "data.yaml")); err == nil && strings.Contains(string(data), "s3cr3t") {
		t.Fatal("a referenced link was followed outside the project")
	}
}

func TestRuboCopSkipsLinkedFolders(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "leak.rb"), []byte("def leaked\n  eval(LEAKMARK)\nend\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := writeProject(t, map[string]string{"app.rb": "def main\n  1\nend\n"})
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	out := runTool(t, "rubocop", root, model.NetworkOff)
	if out.Status != model.ExecOK {
		t.Fatalf("status %s %s", out.Status, out.Reason)
	}
	if seen := fmt.Sprintf("%+v %+v %s", out.Findings, out.Unanalyzed, out.Raw); strings.Contains(seen, "leak") {
		t.Fatalf("rubocop read a linked folder outside the project: %s", seen)
	}
}

func TestLizardAndVultureSkipLinkedFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.py")
	leak := "token = https://user:LEAKMARK@host\ndef leaked(x):\n" + strings.Repeat("    if x:\n        x = 1\n", 30) + "    return x\n"
	if err := os.WriteFile(outside, []byte(leak), 0o600); err != nil {
		t.Fatal(err)
	}
	root := writeProject(t, map[string]string{"app.py": "def main():\n    return 1\n\nmain()\n"})
	if err := os.Symlink(outside, filepath.Join(root, "creds.py")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"lizard", "vulture"} {
		t.Run(id, func(t *testing.T) {
			out := runTool(t, id, root, model.NetworkOff)
			if out.Status != model.ExecOK {
				t.Fatalf("status %s %s", out.Status, out.Reason)
			}
			seen := fmt.Sprintf("%+v %+v %s %s", out.Findings, out.Unanalyzed, out.Raw, out.Stderr)
			if strings.Contains(seen, "LEAKMARK") || strings.Contains(seen, "leaked") || strings.Contains(seen, "creds.py") {
				t.Fatalf("%s read a linked file outside the project: %s", id, seen)
			}
		})
	}
}

func TestKubeLinterRendersChartsWithoutLinksOrRemoteSchemas(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); _, _ = w.Write([]byte(`{"type":"object"}`)) }))
	defer server.Close()
	secret := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(secret, []byte("LEAKMARK"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := writeProject(t, map[string]string{
		"chart/Chart.yaml":         "apiVersion: v2\nname: x\nversion: 0.1.0\n",
		"chart/values.yaml":        "{}\n",
		"chart/values.schema.json": `{"$ref":"` + server.URL + `/schema.json"}`,
		"chart/templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - name: c{{ .Files.Get \"files/x\" | lower }}\n      image: nginx:latest\n      securityContext: {privileged: true}\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "chart/files"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "chart/files/x")); err != nil {
		t.Fatal(err)
	}
	out := runTool(t, "kube-linter", root, model.NetworkOff)
	seen := strings.ToLower(fmt.Sprintf("%+v %+v %s %s", out.Findings, out.Unanalyzed, out.Raw, out.Stderr))
	if strings.Contains(seen, "leakmark") || hits.Load() != 0 {
		t.Fatalf("helm read a linked file or fetched a remote schema (%d requests): %s", hits.Load(), seen)
	}
	if out.Status != model.ExecOK || !found(out.Findings, expectation{"kube-linter.privileged-container", "chart/templates/pod.yaml", 0}) {
		t.Fatalf("the chart must still be linted: status %s %s %+v %+v", out.Status, out.Reason, out.Findings, out.Unanalyzed)
	}
}
