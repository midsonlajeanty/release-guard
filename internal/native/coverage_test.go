package native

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

func TestCoverageReadsEachFormat(t *testing.T) {
	root := t.TempDir()
	long := strings.Repeat("x = 1\n", 12)
	for rel, content := range map[string]string{"shop/price.py": long, "shop/unused.py": long, "tests/test_price.py": long, "a/util.py": long, "b/util.py": long,
		"pkg/total.go": long, "core/src/main/java/demo/Price.java": long} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lines := func(hit, miss int) (s string) {
		for i := range hit + miss {
			s += map[bool]string{true: `<line number="%d" hits="1"/>`, false: `<line number="%d" hits="0"/>`}[i < hit]
			s = strings.Replace(s, "%d", string(rune('0'+i)), 1)
		}
		return s
	}
	reports := map[string]string{
		"cobertura": `<?xml version="1.0" ?><coverage><sources><source>` + root + `/shop</source></sources><packages><package><classes>` +
			`<class filename="price.py"><lines>` + lines(3, 1) + `</lines></class>` +
			`<class filename="unused.py"><lines>` + lines(0, 10) + `</lines></class>` +
			`<class filename="util.py"><lines>` + lines(1, 0) + `</lines></class></classes></package></packages></coverage>`,
		"lcov":   "TN:\nSF:" + root + "/shop/price.py\nDA:1,4\nDA:2,0\nend_of_record\nSF:tests/test_price.py\nDA:1,0\nend_of_record\nSF:elsewhere/x.py\nDA:1,1\nend_of_record\n",
		"go":     "mode: set\nexample.com/m/pkg/total.go:1.1,2.2 3 1\nexample.com/m/pkg/total.go:3.1,4.2 1 0\nexample.com/m/pkg/total.go:3.1,4.2 1 1\n",
		"jacoco": `<?xml version="1.0"?><!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd"><report name="x"><package name="demo"><sourcefile name="Price.java"><counter type="LINE" missed="1" covered="3"/></sourcefile></package></report>`,
	}
	want := map[string]string{
		"cobertura": "21.4% of 14 lines run by the tests, in 2 files", "lcov": "33.3% of 3 lines run by the tests, in 2 files",
		"go": "100.0% of 4 statements run by the tests, in 1 files", "jacoco": "75.0% of 4 lines run by the tests, in 1 files",
	}
	for format, content := range reports {
		report := filepath.Join(t.TempDir(), format+".txt")
		if err := os.WriteFile(report, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Hour)
		_ = filepath.Walk(root, func(p string, _ os.FileInfo, _ error) error { return os.Chtimes(p, old, old) })
		out, err := coverage{}.Run(context.Background(), tools.RunContext{Root: root, Options: tools.Options{Coverage: []string{report}}})
		if err != nil || out.Status != model.ExecOK || !strings.Contains(out.Reason, want[format]) {
			t.Errorf("%s: status %s: %s, %v", format, out.Status, out.Reason, err)
		}
		switch format {
		case "cobertura":
			if len(out.Findings) != 1 || out.Findings[0].Path != "shop/unused.py" || len(out.Unanalyzed) != 1 {
				t.Errorf("cobertura: %+v %+v", out.Findings, out.Unanalyzed)
			}
		case "lcov":
			if len(out.Findings) != 0 || len(out.Unanalyzed) != 1 || !strings.Contains(out.Unanalyzed[0].Reason, "1 files") {
				t.Errorf("lcov: %+v %+v", out.Findings, out.Unanalyzed)
			}
		}
	}
	report := filepath.Join(t.TempDir(), "stale.info")
	if err := os.WriteFile(report, []byte("SF:shop/price.py\nDA:1,1\nend_of_record\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(report, past, past)
	_ = os.Chtimes(filepath.Join(root, "shop/price.py"), time.Now(), time.Now())
	if out, _ := (coverage{}).Run(context.Background(), tools.RunContext{Root: root, Options: tools.Options{Coverage: []string{report}}}); len(out.Unanalyzed) != 1 || !strings.Contains(out.Unanalyzed[0].Reason, "code changed") {
		t.Errorf("stale report: %+v", out.Unanalyzed)
	}
}
