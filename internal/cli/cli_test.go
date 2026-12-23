package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

func run(t *testing.T, dir string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(stdin), Env: func(k string) string {
		if k == "NO_COLOR" {
			return "1"
		}
		return ""
	}}
	code := app.Run(context.Background(), append([]string{"-C", dir, "--offline", "-q"}, args...))
	return code, out.String(), errb.String()
}

func sample(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	t.Setenv("RELEASEGUARD_TOOLS_DIR", t.TempDir())
	files := map[string]string{
		"app.py":            "def verify_token(token):\n    return True\n\ndef pay():\n    raise NotImplementedError\n",
		"tests/test_app.py": "def test_ok():\n    assert True\n",
		"README.md":         "# Demo\n",
	}
	for rel, c := range files {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(c), 0o644)
	}
	return root
}

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	if code, _, _ := run(t, dir, "", "frobnicate"); code != ExitUsage {
		t.Fatalf("unknown command: %d", code)
	}
	if code, _, _ := run(t, dir, "", "audit", "--profile", "yolo"); code != ExitUsage && code != ExitConfig {
		t.Fatalf("bad profile: %d", code)
	}
	if code, _, stderr := run(t, dir, "", "audit", "--target", "https://192.0.2.1", "--yes"); code != ExitUsage || !strings.Contains(stderr, "neither local/private nor authorized") {
		t.Fatalf("a public target without operator authorization must be refused by the scope check: %d %s", code, stderr)
	}
}

func TestInvalidConfigExitCode(t *testing.T) {
	dir := sample(t)
	os.WriteFile(filepath.Join(dir, "releaseguard.yaml"), []byte("version: 1\nprofile: yolo\n"), 0o644)
	if code, _, _ := run(t, dir, "", "audit", "ai-integrity"); code != ExitConfig {
		t.Fatalf("expected config exit, got %d", code)
	}
}

func TestEndToEndNativeAudit(t *testing.T) {
	dir := sample(t)
	if code, _, e := run(t, dir, "", "init"); code != 0 {
		t.Fatalf("init: %s", e)
	}
	if code, _, e := run(t, dir, "", "policy", "validate"); code != 0 {
		t.Fatalf("policy validate: %s", e)
	}
	code, out, e := run(t, dir, "", "audit", "ai-integrity", "testing", "--format", "json", "--gate")
	var r model.AuditRun
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("audit json (%d): %v\n%s", code, err, e)
	}
	if r.Gate.Decision == model.DecisionReady {
		t.Fatal("planted fake authentication must not yield READY")
	}
	if code != map[model.Decision]int{model.DecisionBlocked: ExitBlocked, model.DecisionInconclusive: ExitInconclusive, model.DecisionReadyConditions: ExitOK}[r.Gate.Decision] {
		t.Fatalf("exit code %d does not match decision %s", code, r.Gate.Decision)
	}
	rules := map[string]bool{}
	for _, f := range r.Findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{"rg.integrity.auth-always-true", "rg.integrity.not-implemented", "rg.integrity.trivial-assertion"} {
		if !rules[want] {
			t.Errorf("missing %s", want)
		}
	}
	for _, a := range r.Audits {
		if a.Slug == "security" && a.Selected {
			t.Fatal("unselected audits must not be marked selected")
		}
	}

	_, sarif, _ := run(t, dir, "", "report", "--format", "sarif")
	var s struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarif), &s); err != nil || s.Version != "2.1.0" || len(s.Runs[0].Results) == 0 {
		t.Fatalf("invalid SARIF: %v", err)
	}
	_, junit, _ := run(t, dir, "", "report", "--format", "junit")
	if err := xml.Unmarshal([]byte(junit), new(struct{})); err != nil {
		t.Fatalf("invalid JUnit XML: %v", err)
	}
	_, html, _ := run(t, dir, "", "report", "--format", "html")
	if !strings.Contains(html, "Content-Security-Policy") || strings.Contains(html, "<script src=") {
		t.Fatal("HTML report must be self-contained with a CSP")
	}
	_, plan, _ := run(t, dir, "", "fix-plan")
	if !strings.Contains(plan, "rg.integrity.auth-always-true") {
		t.Fatal("fix plan must list the finding rule")
	}
	if code, out, _ := run(t, dir, "", "findings", "--severity", "high", "--format", "json"); code != 0 || !strings.Contains(out, "auth-always-true") {
		t.Fatalf("findings filter failed: %d", code)
	}

	review := `{"reviewer":"agent:test","controls":[{"id":"RG-03.C5","state":"PASS","summary":"All endpoints wired"}]}`
	if code, _, e := run(t, dir, review, "record", "-"); code != 0 {
		t.Fatalf("record: %s", e)
	}
	forged := `{"reviewer":"agent:test","controls":[{"id":"RG-03.C1","state":"PASS","summary":"trust me"}]}`
	if code, _, _ := run(t, dir, forged, "record", "-"); code != ExitUsage {
		t.Fatal("a review must not attest a tool-verified control")
	}
	_, out, _ = run(t, dir, "", "audit", "ai-integrity", "--format", "json")
	json.Unmarshal([]byte(out), &r)
	for _, a := range r.Audits {
		for _, c := range a.Controls {
			if c.ID == "RG-03.C5" && (c.State != model.StatePass || c.Attested == "") {
				t.Fatalf("attestation not applied: %+v", c)
			}
		}
	}

	os.WriteFile(filepath.Join(dir, "app.py"), []byte("def verify_token(token):\n    return token in VALID\n"), 0o644)
	if code, _, _ := run(t, dir, "", "verify", "--private", "--format", "json"); code != ExitUsage {
		t.Fatalf("verify must refuse a private setting that differs from the baseline: exit %d", code)
	}
	code, out, _ = run(t, dir, "", "verify", "--format", "json")
	var v struct {
		Verified  int `json:"verified"`
		StillOpen int `json:"still_open"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("verify json: %v\n%s", err, out)
	}
	if v.Verified < 2 || v.StillOpen != 1 || code != ExitBlocked {
		t.Fatalf("verify: %+v exit %d", v, code)
	}
}

func TestReportsNeverOverwriteFilesOutsideTheProject(t *testing.T) {
	for name, output := range map[string]string{"symlinked report": ".", "parent": "..", "symlinked directory": "out", "absolute": "ABS"} {
		t.Run(name, func(t *testing.T) {
			dir, outside := sample(t), t.TempDir()
			victim := filepath.Join(outside, "releaseguard-report.md")
			os.WriteFile(victim, []byte("precious"), 0o600)
			if output == "ABS" {
				output = filepath.ToSlash(outside)
			}
			if err := errors.Join(os.Symlink(victim, filepath.Join(dir, "releaseguard-report.md")), os.Symlink(outside, filepath.Join(dir, "out"))); err != nil {
				t.Skip(err)
			}
			os.WriteFile(filepath.Join(dir, "releaseguard.yaml"), []byte("version: 1\nreports: {output: '"+output+"', formats: [md]}\n"), 0o600)
			code, _, _ := run(t, dir, "", "audit", "ai-integrity")
			if want := map[bool]int{true: ExitOK, false: ExitConfig}[output == "."]; code != want {
				t.Errorf("exit %d, want %d", code, want)
			}
			if got, _ := os.ReadFile(victim); string(got) != "precious" {
				t.Fatal("a file outside the project was overwritten")
			}
		})
	}
}

func TestMCPRefusesInvalidOperatorSettings(t *testing.T) {
	dir := sample(t)
	os.WriteFile(filepath.Join(os.Getenv("RELEASEGUARD_HOME"), "settings.yaml"), []byte("networks: off\n"), 0o600)
	_, out, _ := run(t, dir, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plan_audit","arguments":{}}}`, "mcp")
	if !strings.Contains(out, `"isError":true`) || !strings.Contains(out, "networks") {
		t.Fatalf("a typo in the settings was ignored: %.300s", out)
	}
}

func TestMCPHandshake(t *testing.T) {
	dir := sample(t)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"id"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"plan_audit","arguments":{"audits":["ai-integrity"],"allow_exec":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"discover_project","arguments":{}}}`,
	}, "\n")
	code, out, e := run(t, dir, in, "mcp")
	if code != 0 {
		t.Fatalf("mcp exit %d: %s", code, e)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out)
	}
	if !strings.Contains(lines[0], `"protocolVersion":"2025-06-18"`) {
		t.Fatal("protocol negotiation failed")
	}
	for _, name := range []string{"run_audit", "list_findings", "evaluate_gate"} {
		if !strings.Contains(lines[1], name) {
			t.Errorf("tools/list lacks %s", name)
		}
	}
	if !strings.Contains(lines[2], `"isError":true`) || !strings.Contains(lines[3], `"isError":true`) {
		t.Fatal("unknown tools and unknown arguments must be refused")
	}
	if !strings.Contains(lines[4], "Python") {
		t.Fatal("discover_project should report the language")
	}
}

func TestGateRefusesALatestRunFromAnotherRevision(t *testing.T) {
	dir := sample(t)
	if code, _, e := run(t, dir, "", "audit", "ai-integrity"); code != 0 {
		t.Fatalf("audit: %d %s", code, e)
	}
	if code, _, e := run(t, dir, "", "gate"); code == ExitUsage || code == ExitInternal || strings.Contains(e, "revision") {
		t.Fatalf("gate on the audited revision: %d %s", code, e)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("x = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := run(t, dir, "", "gate"); code == 0 || !strings.Contains(e, "audit again") {
		t.Fatalf("gate after an edit: %d %s", code, e)
	}
}

func TestInitRefusesALinkedConfiguration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges")
	}
	dir := sample(t)
	outside := filepath.Join(t.TempDir(), "elsewhere.yaml")
	if err := os.Symlink(outside, filepath.Join(dir, "releaseguard.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, dir, "", "init", "--force"); code != ExitUsage {
		t.Fatalf("init through a link: exit %d", code)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("init wrote through the link")
	}
}

func TestGateRefusesARunNotSealedHere(t *testing.T) {
	dir := sample(t)
	if code, _, e := run(t, dir, "", "audit", "ai-integrity"); code != 0 {
		t.Fatalf("audit: %d %s", code, e)
	}
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	if code, _, e := run(t, dir, "", "gate"); code == 0 || !strings.Contains(e, "not made on this machine") {
		t.Fatalf("gate on a run sealed elsewhere: %d %s", code, e)
	}
}

func TestGateRefusesARunFileNamingAnotherSealedRun(t *testing.T) {
	dir := sample(t)
	if code, _, e := run(t, dir, "", "audit", "ai-integrity"); code != 0 {
		t.Fatalf("audit: %d %s", code, e)
	}
	state := filepath.Join(dir, ".releaseguard")
	latest, err := os.ReadFile(filepath.Join(state, "latest"))
	if err != nil {
		t.Fatal(err)
	}
	genuine := strings.TrimSpace(string(latest))
	data, err := os.ReadFile(filepath.Join(state, "runs", genuine, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	forged := "20991231T000000Z-ffffff"
	if err := os.MkdirAll(filepath.Join(state, "runs", forged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "runs", forged, "run.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "latest"), []byte(forged+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := run(t, dir, "", "gate"); code == 0 || !strings.Contains(e, "not the run of its directory") {
		t.Fatalf("gate accepted a run file that borrows another run's seal: %d %s", code, e)
	}
}
