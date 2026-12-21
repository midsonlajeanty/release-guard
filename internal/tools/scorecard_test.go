package tools_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
)

// The report is the one OpenSSF published for pallets/flask on 2026-11-30. The script stands for Scorecard, which needs a token.
func TestScorecardReadsTheSettingsOnGitHub(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	report, err := filepath.Abs("testdata/scorecard/flask.json")
	if err != nil {
		t.Fatal(err)
	}
	adapter, _ := tools.NewRegistry(tools.External()...).Get("scorecard")
	var traits []string
	scan := func(script, network string) tools.Output {
		t.Helper()
		binary := filepath.Join(t.TempDir(), "scorecard")
		if err := os.WriteFile(binary, []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // a stand-in the test runs
			t.Fatal(err)
		}
		out, err := adapter.Run(context.Background(), tools.RunContext{Binary: binary, TempDir: t.TempDir(), Timeout: time.Minute,
			Profile: model.ProjectProfile{Traits: traits}, Permissions: model.Permissions{Network: network}, Options: tools.Options{GitHubRepo: "pallets/flask"}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const replay = `[ "$GITHUB_AUTH_TOKEN" = given ] && [ -z "$GITHUB_TOKEN" ] && [ "$1" = --repo=github.com/pallets/flask ] && cat `
	t.Setenv("GITHUB_TOKEN", "of another tool")
	t.Setenv("GITHUB_AUTH_TOKEN", "")
	if out := scan(replay+report, model.NetworkMetadata); out.Status != model.ExecSkipped || !strings.Contains(out.Reason, "GITHUB_AUTH_TOKEN") {
		t.Errorf("without a token: status %s: %s", out.Status, out.Reason)
	}
	t.Setenv("GITHUB_AUTH_TOKEN", "given")
	if out := scan(replay+report, model.NetworkOff); out.Status != model.ExecSkipped {
		t.Errorf("offline: status %s", out.Status)
	}
	out := scan(replay+report, model.NetworkMetadata)
	got := map[string]string{}
	for _, f := range out.Findings {
		got[f.RuleID] = f.ControlID + " " + string(f.Severity)
	}
	if out.Status != model.ExecOK || len(got) != 3 || got["scorecard.Branch-Protection"] != "RG-16.C8 medium" || got["scorecard.Signed-Releases"] != "RG-04.C11 low" {
		t.Fatalf("status %s: %s %v", out.Status, out.Reason, got)
	}
	if out := scan(`echo '{"checks":[{"name":"Code-Review","score":-1,"reason":"no commits"}]}'`, model.NetworkMetadata); out.Status != model.ExecFailed || len(out.Findings) != 0 {
		t.Errorf("no answer must not look clean: status %s", out.Status)
	}
	if out := scan("echo 'bad credentials' >&2; exit 1", model.NetworkMetadata); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "bad credentials") {
		t.Errorf("refused token: status %s: %s", out.Status, out.Reason)
	}
	traits = []string{model.TraitPrivate}
	if out := scan(`[ "$2" = --checks=Signed-Releases ] && echo '{"checks":[{"name":"Signed-Releases","score":10,"reason":"ok"}]}'`, model.NetworkMetadata); out.Status != model.ExecOK || len(out.Unanalyzed) != 0 {
		t.Errorf("private: status %s: %s, unanalyzed %v", out.Status, out.Reason, out.Unanalyzed)
	}
	for _, repo := range []string{"flask", "--org/x", "a/b/c", "https://github.com/a/b"} {
		if tools.CheckGitHubRepo(repo, false) == nil {
			t.Errorf("%q accepted", repo)
		}
	}
}
