package tools

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

// mirror copies only the listed files, so a tool that loads configuration next to them finds none from the project.
func mirror(root, dst string, rels []string) error {
	for _, rel := range rels {
		if err := mirrorAs(root, dst, rel, rel); err != nil {
			return err
		}
	}
	return nil
}

func mirrorAs(root, dst, rel, name string) error {
	target := filepath.Join(dst, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // discovery lists regular files inside the project
	if err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o600) //nolint:gosec // the target stays under the temporary copy
}

func sourceFiles(p model.ProjectProfile, extensions ...string) []string {
	var out []string
	for _, group := range []string{discovery.GroupSource, discovery.GroupTest} {
		for _, f := range p.FilesOf(group) {
			if slices.Contains(extensions, strings.ToLower(path.Ext(f))) && !isIgnoredPath(f) {
				out = append(out, f)
			}
		}
	}
	return out
}

func markdownFiles(p model.ProjectProfile) []string {
	var out []string
	for _, f := range p.FilesOf(discovery.GroupMarkdown) {
		if strings.HasSuffix(strings.ToLower(f), ".md") && !isIgnoredPath(f) {
			out = append(out, f)
		}
	}
	return out
}
