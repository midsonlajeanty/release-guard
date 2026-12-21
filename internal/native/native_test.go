package native

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/execx"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
)

func project(t *testing.T, files map[string]string) (string, model.ProjectProfile) {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prof, err := discovery.Discover(root, discovery.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return root, prof
}

func runAll(t *testing.T, root string, prof model.ProjectProfile) map[string][]tools.RawFinding {
	t.Helper()
	out := map[string][]tools.RawFinding{}
	for _, a := range All() {
		if a.Definition().Risk != tools.RiskPassive {
			continue
		}
		if ok, _ := a.Applicable(prof); !ok {
			continue
		}
		res, err := a.Run(context.Background(), tools.RunContext{Root: root, Profile: prof, TempDir: t.TempDir()})
		if err != nil || (res.Status != model.ExecOK && res.Status != model.ExecNoInput) {
			t.Fatalf("%s: %s %v", a.Definition().ID, res.Reason, err)
		}
		for _, f := range res.Findings {
			out[f.RuleID] = append(out[f.RuleID], f)
		}
	}
	return out
}

func TestIntegrityFindsPlantedFlawsOnly(t *testing.T) {
	root, prof := project(t, map[string]string{
		"src/auth.py":        "def verify_token(token):\n    return True\n\ndef charge():\n    raise NotImplementedError\n\ntry:\n    x()\nexcept Exception:\n    pass\n",
		"src/clean.py":       "def add(a, b):\n    # explain the TODO list feature to users\n    return a + b\n",
		"tests/test_auth.py": "def test_ok():\n    assert True\n\ndef test_empty():\n    pass\n\ndef test_real():\n    assert add(1, 2) == 3\n",
		"README.md":          "Call verify_token() which must not return True for everyone. raise NotImplementedError in docs.\n",
	})
	got := runAll(t, root, prof)
	for _, rule := range []string{"rg.integrity.auth-always-true", "rg.integrity.not-implemented", "rg.integrity.swallowed-exception", "rg.integrity.trivial-assertion", "rg.integrity.empty-test"} {
		if len(got[rule]) != 1 {
			t.Errorf("%s: expected 1 finding, got %d", rule, len(got[rule]))
		}
	}
	for rule, fs := range got {
		for _, f := range fs {
			if (f.Path == "README.md" && !strings.HasPrefix(rule, "rg.docs.")) || f.Path == "src/clean.py" {
				t.Errorf("false positive %s in %s", rule, f.Path)
			}
		}
	}
}

func TestConfigEnvFiles(t *testing.T) {
	root, prof := project(t, map[string]string{
		".env":         "DB_PASSWORD=s3cr3t-value\n",
		".env.example": "DB_PASSWORD=\nAPI_KEY=changeme\n",
		"app.py":       "import os\nos.environ['DB_PASSWORD']\n",
	})
	got := runAll(t, root, prof)
	fs := got["rg.config.env-file-secrets"]
	if len(fs) != 1 || fs[0].Path != ".env" || fs[0].Severity != model.SeverityHigh {
		t.Fatalf("unexpected env findings: %+v", fs)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte(".env\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = runAll(t, root, prof)
	if fs := got["rg.config.env-file-secrets"]; len(fs) != 1 || fs[0].Severity != model.SeverityLow {
		t.Fatalf("ignored .env should be low: %+v", fs)
	}
}

func TestDockerfileChecks(t *testing.T) {
	root, prof := project(t, map[string]string{
		"Dockerfile":      "FROM python:latest\nRUN curl -sSL https://x.example/install.sh | sh\nCMD [\"app\"]\n",
		"good/Dockerfile": "FROM python:3.13-slim@sha256:" + "a" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\nUSER app\n",
	})
	got := runAll(t, root, prof)
	for _, rule := range []string{"rg.config.docker-unpinned-base", "rg.config.pipe-to-shell", "rg.config.docker-root"} {
		if len(got[rule]) != 1 || got[rule][0].Path != "Dockerfile" {
			t.Errorf("%s: %+v", rule, got[rule])
		}
	}
}

func TestDocsAndTests(t *testing.T) {
	root, prof := project(t, map[string]string{"main.go": "package main\nfunc main() {}\n", "go.mod": "module x\n\ngo 1.22\n"})
	got := runAll(t, root, prof)
	for _, rule := range []string{"rg.docs.missing-readme", "rg.docs.missing-license", "rg.tests.none"} {
		if len(got[rule]) == 0 {
			t.Errorf("expected %s", rule)
		}
	}
}

func TestReadTextRefusesSymlinksAndBinaries(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("outside"), 0o600)
	link := filepath.Join(root, "link.py")
	if err := os.Symlink(secret, link); err != nil {
		t.Skip("symlinks unsupported")
	}
	if readText(link) != nil {
		t.Fatal("symlink must not be followed")
	}
	bin := filepath.Join(root, "b.py")
	os.WriteFile(bin, []byte{0x7f, 'E', 'L', 'F', 0, 0, 1}, 0o644)
	if readText(bin) != nil {
		t.Fatal("binary must be skipped")
	}
}

func TestTestRunNeedsAuthorizationAndReportsFailures(t *testing.T) {
	root, prof := project(t, map[string]string{
		"go.mod":    "module example.com/x\n\ngo 1.22\n",
		"x.go":      "package x\n\nfunc Add(a, b int) int { return a - b }\n",
		"x_test.go": "package x\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"wrong\")\n\t}\n}\n",
	})
	rc := tools.RunContext{Root: root, Profile: prof, TempDir: t.TempDir(), Timeout: 2 * time.Minute}
	out, err := testRun{}.Run(context.Background(), rc)
	if err != nil || out.Status != model.ExecSkipped {
		t.Fatalf("must refuse without --allow-exec: %s %v", out.Status, err)
	}
	if _, ok := execx.LookPath("go"); !ok {
		t.Skip("go toolchain not on PATH")
	}
	rc.Permissions.ExecProject = true
	out, err = testRun{}.Run(context.Background(), rc)
	if err != nil || out.Status != model.ExecOK {
		t.Fatalf("status %s %s %v", out.Status, out.Reason, err)
	}
	if len(out.Findings) != 1 || out.Findings[0].ControlID != "RG-09.C1" {
		t.Fatalf("failing suite must produce one RG-09.C1 finding: %+v", out.Findings)
	}
}

func TestIntegrityIgnoresPatternsInsideStrings(t *testing.T) {
	root, prof := project(t, map[string]string{
		"rules.go":        "package rules\n\nvar re = regexp.MustCompile(`raise NotImplementedError|todo!\\(`)\nvar msg = \"panic(\\\"not implemented\\\")\"\n",
		"gen_test.go":     "package rules\n\nvar fixture = \"def test_ok():\\n    assert True\\n\"\n",
		"real.py":         "def f():\n    raise NotImplementedError\n",
		"tests/test_x.py": "def test_x():\n    assert True\n",
	})
	got := runAll(t, root, prof)
	for _, f := range append(got["rg.integrity.not-implemented"], got["rg.integrity.trivial-assertion"]...) {
		if f.Path == "rules.go" || f.Path == "gen_test.go" {
			t.Errorf("pattern inside a string literal flagged: %s:%d", f.Path, f.Line)
		}
	}
	if len(got["rg.integrity.not-implemented"]) != 1 || len(got["rg.integrity.trivial-assertion"]) != 1 {
		t.Fatalf("real occurrences must still be found: %d %d", len(got["rg.integrity.not-implemented"]), len(got["rg.integrity.trivial-assertion"]))
	}
}

func TestPrivateProjectSkipsOpenSourceDocuments(t *testing.T) {
	root, prof := project(t, map[string]string{"main.go": "package main\nfunc main() {}\n", "go.mod": "module x\n\ngo 1.22\n"})
	prof.Traits = append(prof.Traits, model.TraitPrivate)
	got := runAll(t, root, prof)
	for _, rule := range []string{"rg.docs.missing-license", "rg.docs.missing-security-policy"} {
		if len(got[rule]) != 0 {
			t.Errorf("%s raised for a private project", rule)
		}
	}
	if len(got["rg.docs.missing-readme"]) == 0 {
		t.Error("a private project still needs a README")
	}
}

func TestSetupOnlyGoTestFileNeedsNoAssertion(t *testing.T) {
	root, prof := project(t, map[string]string{
		"go.mod":        "module x\n",
		"x.go":          "package x\n",
		"main_test.go":  "package x\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\n",
		"empty_test.go": "package x\n\nimport \"testing\"\n\nfunc TestNothing(t *testing.T) {}\n",
	})
	var paths []string
	for _, f := range runAll(t, root, prof)["rg.integrity.no-assertions"] {
		paths = append(paths, f.Path)
	}
	if len(paths) != 1 || paths[0] != "empty_test.go" {
		t.Fatalf("flagged %v, want only empty_test.go", paths)
	}
}
