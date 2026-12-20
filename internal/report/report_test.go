package report

import (
	"strings"
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

func TestMarkdownEscapesRepositoryNames(t *testing.T) {
	run := &model.AuditRun{
		Project:    model.ProjectProfile{Components: []model.Component{{Manifest: "a|b`c/package.json", Ecosystem: "npm"}}},
		Evidence:   []model.Evidence{{ID: "EV-x", Path: "evidence/x.json", SHA256: "abc"}},
		Executions: []model.ToolExecution{{Tool: "x", Status: model.ExecOK, EvidenceID: "EV-x"}},
	}
	var b strings.Builder
	if err := Markdown(&b, run); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "`a\\|b'c/package.json`") {
		t.Fatalf("manifest name not escaped:\n%s", b.String())
	}
}
