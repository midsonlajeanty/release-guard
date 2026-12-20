package tools

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyProjectSkipsCachesAndStopsWhenCanceled(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	for _, rel := range []string{"src/a.go", "vendor/lib.go", "__pycache__/x.pyc"} {
		if err := os.MkdirAll(filepath.Join(from, filepath.Dir(rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(from, rel), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyProject(context.Background(), from, to); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]bool{"src/a.go": true, "vendor/lib.go": true, "__pycache__/x.pyc": false} {
		if _, err := os.Stat(filepath.Join(to, rel)); (err == nil) != want {
			t.Errorf("%s copied=%v, want %v", rel, err == nil, want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := copyProject(ctx, from, t.TempDir()); err == nil {
		t.Fatal("a canceled copy went on")
	}
}
