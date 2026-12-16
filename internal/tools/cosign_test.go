package tools_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

func TestReleaseFilesNeedASigner(t *testing.T) {
	dir := t.TempDir()
	for _, r := range []tools.ReleaseFiles{{Dir: dir}, {Dir: dir, Signer: "*"}, {Dir: dir, Signer: "a@example.com"}, {Signer: "a@example.com"}, {Dir: dir + "/missing", Signer: "https://github.com/a/b/*"}} {
		if _, err := r.Checked(); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
	if r, err := (tools.ReleaseFiles{Dir: dir, Signer: "https://github.com/a/b/*"}).Checked(); err != nil || r.Issuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("issuer %q, error %v", r.Issuer, err)
	}
}

// The folder testdata/cosign holds the signed checksums of SOPS 3.13.3 and the public keys of Sigstore, so the test needs no network.
func TestCosignChecksReleaseFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the real Cosign")
	}
	adapter, _ := tools.NewRegistry(tools.External()...).Get("cosign")
	binary := tools.Resolve(context.Background(), adapter.Definition())
	if !binary.Found {
		t.Skip("cosign not installed")
	}
	const list, bundle, signer = "sops-v3.13.3.checksums.txt", "sops-v3.13.3.checksums.sigstore.json", "https://github.com/getsops/sops/*"
	cache := t.TempDir()
	if err := os.CopyFS(filepath.Join(cache, "sigstore"), os.DirFS("testdata/cosign/keys")); err != nil {
		t.Fatal(err)
	}
	check := func(signer string, change func(write func(name, text string))) (tools.Output, string) {
		t.Helper()
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS("testdata/cosign/release")); err != nil {
			t.Fatal(err)
		}
		change(func(name, text string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		release, err := tools.ReleaseFiles{Dir: dir, Signer: signer}.Checked()
		if err != nil {
			t.Fatal(err)
		}
		out, err := adapter.Run(context.Background(), tools.RunContext{
			Binary: binary.Path, Timeout: time.Minute, TempDir: t.TempDir(), Permissions: model.Permissions{Network: model.NetworkOff}, Options: tools.Options{Release: release},
		})
		if err != nil {
			t.Fatal(err)
		}
		var rules []string
		for _, f := range out.Findings {
			rules = append(rules, string(f.Severity)+" "+f.RuleID)
		}
		return out, strings.Join(rules, ",")
	}
	same := func(func(string, string)) {}

	t.Setenv("RELEASE_GUARD_CACHE_DIR", t.TempDir())
	if out, _ := check(signer, same); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "public keys") {
		t.Errorf("without keys: status %s: %s", out.Status, out.Reason)
	}
	t.Setenv("RELEASE_GUARD_CACHE_DIR", cache)
	for name, c := range map[string]struct {
		signer, rules, reason string
		change                func(func(string, string))
	}{
		"signed":        {signer, "", "1 of 1 ", same},
		"other signer":  {"https://github.com/getsops/other/*", "high cosign.wrong-signer", "0 of 1 ", same},
		"not a pattern": {"https://github.com/getsops/sop.", "high cosign.wrong-signer", "0 of 1 ", same},
		"changed list": {signer, "high cosign.invalid-signature", "0 of 1 ", func(write func(string, string)) {
			write(list, "changed")
			write(list+".sigstore.json", readText(t, "testdata/cosign/release/"+bundle))
		}},
		"changed file": {signer, "high cosign.changed-file", "1 of 2 ", func(write func(string, string)) { write("sops-v3.13.3.darwin.amd64", "changed") }},
		"extra file":   {signer, "low cosign.no-signature", "1 of 2 ", func(write func(string, string)) { write("extra.zip", "x"); write("metadata.json", "{}") }},
	} {
		out, rules := check(c.signer, c.change)
		if out.Status != model.ExecOK || rules != c.rules || !strings.HasPrefix(out.Reason, c.reason) {
			t.Errorf("%s: status %s: %s, findings %s", name, out.Status, out.Reason, rules)
		}
	}
}

func readText(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name) //nolint:gosec // test data
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
