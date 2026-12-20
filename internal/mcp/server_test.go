package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordReviewRefusesHumanReviewers(t *testing.T) {
	root := t.TempDir()
	s := &server{opts: Options{Root: root}}
	raw, _ := json.Marshal(map[string]any{"review": map[string]any{"reviewer": "human:jane", "controls": []any{map[string]any{"id": "RG-05.C5", "state": "PASS", "summary": "s"}}}})
	if _, err := s.call(context.Background(), "record_review", raw); err == nil {
		t.Fatal("an MCP client recorded a human attestation")
	}
	if _, err := os.Stat(filepath.Join(root, ".release-guard", "reviews.json")); err == nil {
		t.Fatal("reviews.json was written")
	}
}
