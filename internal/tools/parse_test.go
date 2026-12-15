package tools

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

func TestClassifyLicenses(t *testing.T) {
	for expr, want := range map[string]licenseClass{
		"MIT": licensePermissive, "Apache-2.0 AND BSD-3-Clause": licensePermissive,
		"GPL-3.0-or-later OR MIT": licensePermissive, "GPL-2.0-only": licenseStrong, "AGPL-3.0": licenseStrong,
		"MIT AND GPL-3.0-only": licenseStrong, "LGPL-2.1-or-later": licenseWeak, "MPL-2.0": licenseWeak,
		"GPL-2.0-only WITH Classpath-exception-2.0": licenseWeak, "UNKNOWN": licenseUnknown, "non-standard": licenseUnknown,
		"MIT OR (GPL-2.0 AND MPL-2.0)": licenseStrong,
	} {
		if got := classifyLicenses([]string{expr}); got != want {
			t.Errorf("%s: got %d want %d", expr, got, want)
		}
	}
	if classifyLicenses(nil) != licenseUnknown {
		t.Error("a package without license data must not count as permissive")
	}
}

func TestGovulncheckReportsOnlyReachedVulnerabilities(t *testing.T) {
	raw := `{"config":{"protocol_version":"v1.0.0"}}
{"osv":{"id":"GO-1","summary":"Bad parser"}}
{"finding":{"osv":"GO-1","fixed_version":"v1.2.0","trace":[{"module":"m/a","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-1","fixed_version":"v1.2.0","trace":[{"module":"m/a","version":"v1.0.0","package":"m/a/p","function":"Parse","receiver":"*T"},{"module":"x","package":"x","function":"main","position":{"filename":"main.go","line":9,"column":2}}]}}
{"finding":{"osv":"GO-2","trace":[{"module":"m/b","version":"v1.0.0","package":"m/b"}]}}
{"finding":{"osv":"GO-3","fixed_version":"v1.27.5","trace":[{"module":"stdlib","version":"v1.27.1","package":"net/http","function":"Get"}]}}
{"finding":{"osv":"GO-4","fixed_version":"v1.27.10","trace":[{"module":"stdlib","version":"v1.27.1","package":"net/http","function":"Do"}]}}`
	summaries, reaches, err := parseGovulncheck([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	got := map[string]RawFinding{}
	for _, f := range vulnFindings(root, filepath.Join(root, "svc"), summaries, reaches) {
		got[f.RuleID] = f
	}
	called := got["govulncheck.GO-1"]
	if called.Severity != model.SeverityHigh || called.Path != "svc/main.go" || called.Line != 9 || !strings.Contains(called.Title, "T.Parse") {
		t.Errorf("called: %+v", called)
	}
	if f := got["govulncheck.not-reached"]; f.Severity != model.SeverityInfo || !strings.Contains(f.Description, "GO-2") {
		t.Errorf("not reached: %+v", f)
	}
	if f := got["govulncheck.stdlib"]; !strings.Contains(f.Recommendation, "1.27.10") {
		t.Errorf("stdlib: %+v", f)
	}
	if len(got) != 3 {
		t.Errorf("%d findings", len(got))
	}
	if _, _, err := parseGovulncheck(nil); err == nil {
		t.Error("empty output must be an error, not a clean result")
	}
}

func TestOSVUnreadableLockfile(t *testing.T) {
	root := t.TempDir()
	shown := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(root, filepath.VolumeName(root))), "/")
	out := Output{Stderr: []byte("Scanning dir " + root + "\nError during extraction: (extracting as javascript/packagelockjson) " + shown + "/b/package-lock.json: could not extract: unexpected end of JSON input\n")}
	osvUnreadable(root, &out)
	if len(out.Unanalyzed) != 1 || out.Unanalyzed[0].Path != "b/package-lock.json" {
		t.Fatalf("%+v", out.Unanalyzed)
	}
}
