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

// The report is a part of what Trivy 0.77.0 wrote for an image built FROM alpine:3.18.0. The script stands for Trivy.
func TestImageGroupsVulnerabilitiesByPackage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	report, err := filepath.Abs("testdata/trivy-image/alpine-3.18.0.json")
	if err != nil {
		t.Fatal(err)
	}
	adapter, _ := tools.NewRegistry(tools.External()...).Get("trivy-image")
	scan := func(script, network string) tools.Output {
		t.Helper()
		binary := filepath.Join(t.TempDir(), "trivy")
		if err := os.WriteFile(binary, []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // a stand-in the test runs
			t.Fatal(err)
		}
		out, err := adapter.Run(context.Background(), tools.RunContext{Binary: binary, TempDir: t.TempDir(), Timeout: time.Minute,
			Permissions: model.Permissions{Network: network}, Options: tools.Options{Image: "shop:1"}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := scan(`[ "$3" = docker,podman ] && [ "$#" -eq 13 ] && [ "${11}" = --skip-version-check ] && [ "${12}" = --disable-telemetry ] && [ "${13}" = shop:1 ] && cat `+report, model.NetworkMetadata)
	got := map[string]model.Severity{}
	for _, f := range out.Findings {
		got[f.Title] = f.Severity
	}
	if out.Status != model.ExecOK || len(got) != 3 || got["The image is based on alpine 3.18.0, which no longer gets security fixes"] != model.SeverityHigh ||
		got["busybox 1.36.0-r9 in the image has 5 known vulnerabilities"] != model.SeverityCritical {
		t.Fatalf("status %s: %s %v", out.Status, out.Reason, got)
	}
	if out := scan(`echo "FATAL --skip-db-update cannot be specified on the first run" >&2; exit 1`, model.NetworkOff); out.Status != model.ExecFailed || !strings.Contains(out.Reason, "without --offline") {
		t.Errorf("offline without database: status %s: %s", out.Status, out.Reason)
	}
	for _, name := range []string{"--input=/etc/passwd", "../x", "Shop:1", "a b"} {
		if tools.CheckImage(name) == nil {
			t.Errorf("%q accepted", name)
		}
	}
}
