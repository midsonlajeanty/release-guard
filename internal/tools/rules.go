package tools

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
)

//go:embed rules/semgrep/*.yaml
var bundledRules embed.FS

func BundledRules() fs.FS {
	sub, _ := fs.Sub(bundledRules, "rules/semgrep")
	return sub
}

func writeBundledRules(tempDir string) (string, error) {
	dir := filepath.Join(tempDir, "semgrep-rules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	entries, err := fs.ReadDir(bundledRules, "rules/semgrep")
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		data, err := bundledRules.ReadFile("rules/semgrep/" + e.Name())
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func sortedIgnored() []string { return discovery.IgnoredDirNames() }

func isIgnoredPath(rel string) bool { return discovery.InIgnoredDir(rel) }
