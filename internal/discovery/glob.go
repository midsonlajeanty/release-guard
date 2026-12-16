package discovery

import (
	"path"
	"slices"
	"sort"
	"strings"
)

func Excluded(rel string, patterns []string) bool {
	for _, p := range patterns {
		if Match(p, rel) {
			return true
		}
	}
	return false
}

func Match(pattern, rel string) bool {
	pattern = strings.TrimPrefix(strings.TrimSpace(pattern), "./")
	if pattern == "" {
		return false
	}
	pattern = strings.TrimSuffix(pattern, "/")
	if !strings.Contains(pattern, "/") && !strings.HasPrefix(pattern, "**") {
		pattern = "**/" + pattern
	}
	if matchSegments(strings.Split(pattern, "/"), strings.Split(rel, "/")) {
		return true
	}
	return matchSegments(append(strings.Split(pattern, "/"), "**"), strings.Split(rel, "/"))
}

func matchSegments(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegments(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

func IgnoredDirNames() []string {
	out := make([]string, 0, len(ignoredDirs))
	for d := range ignoredDirs {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func InIgnoredDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:max(len(parts)-1, 0)] {
		if ignoredDirs[p] {
			return true
		}
	}
	return false
}

// InTestData tells whether a path is below a directory that holds samples on purpose.
func InTestData(rel string) bool {
	return slices.ContainsFunc(strings.Split(rel, "/"), func(name string) bool { return name == "testdata" || name == "fixtures" })
}
