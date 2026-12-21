package tools_test

import (
	"os"
	"strings"
	"testing"
)

// TestMain keeps tests run from a git hook, which exports GIT_DIR, from writing to the repository under test.
func TestMain(m *testing.M) {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "GIT_") {
			os.Unsetenv(name)
		}
	}
	os.Exit(m.Run())
}
