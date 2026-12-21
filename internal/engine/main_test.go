package engine

import (
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	clearGitEnv()
	home, err := os.MkdirTemp("", "releaseguard-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("RELEASEGUARD_HOME", home)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// clearGitEnv keeps tests run from a git hook, which exports GIT_DIR, from writing to the repository under test.
func clearGitEnv() {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "GIT_") {
			os.Unsetenv(name)
		}
	}
}
