package native

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

type supply struct{}

func (supply) Definition() tools.Definition {
	return define("rg-supply", "Release Guard supply chain hygiene", []string{"lockfiles", "pinning", "update-tool"}, tools.StatusTested, "")
}

func (supply) Applicable(p model.ProjectProfile) (bool, string) {
	if len(p.Components) == 0 {
		return false, "no package manifest found"
	}
	return true, ""
}

var unpinnedRequirement = regexp.MustCompile(`^\s*[A-Za-z0-9][A-Za-z0-9._\-\[\]]*\s*(?:[<>~!]=?[^=].*)?$`)

func (supply) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	for _, c := range rc.Profile.Components {
		if c.Dependencies == 0 || discovery.InIgnoredDir(c.Manifest) {
			continue
		}
		if len(c.Lockfiles) == 0 && !strings.HasPrefix(path.Base(c.Manifest), "requirements") {
			sev := model.SeverityMedium
			if c.Ecosystem == "cargo" && len(c.Kinds) == 0 {
				sev = model.SeverityLow
			}
			out = append(out, tools.RawFinding{
				RuleID: "rg.supply.missing-lockfile", Title: fmt.Sprintf("No lockfile committed for %s component %s", c.Ecosystem, displayPath(c.Path)),
				Description: "Without a lockfile, transitive dependency versions change between builds and vulnerability scans cannot see them.",
				Severity:    sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: c.Manifest, Line: 1, ControlID: "RG-04.C2",
				Recommendation: "Generate and commit the lockfile with the component's package manager.",
				References:     []model.Reference{{Standard: "SLSA", ID: "Build L1", Version: "1.1"}},
			})
		}
		if strings.HasPrefix(path.Base(c.Manifest), "requirements") && len(c.Lockfiles) == 0 {
			content := readText(filepath.Join(rc.Root, filepath.FromSlash(c.Manifest)))
			sc := bufio.NewScanner(bytes.NewReader(content))
			n, unpinned, first := 0, 0, 0
			for sc.Scan() {
				n++
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "==") || strings.Contains(line, "@") {
					continue
				}
				if unpinnedRequirement.MatchString(line) {
					unpinned++
					if first == 0 {
						first = n
					}
				}
			}
			if unpinned > 0 {
				out = append(out, tools.RawFinding{
					RuleID: "rg.supply.unpinned-requirements", Title: fmt.Sprintf("%d Python requirement(s) without an exact version", unpinned),
					Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: c.Manifest, Line: first, ControlID: "RG-04.C2",
					Recommendation: "Pin exact versions or compile a lockfile (uv pip compile, pip-tools, Poetry).", Fingerprint: "unpinned:" + c.Manifest,
				})
			}
		}
	}
	if rc.Profile.Has("dependencies") && !hasUpdateTool(rc.Root) {
		out = append(out, tools.RawFinding{
			RuleID: "rg.supply.no-update-tool", Title: "No Dependabot or Renovate configuration",
			Description: "Nothing proposes the dependency updates that fix known vulnerabilities. A tool configured outside the repository is not visible here.",
			Severity:    model.SeverityLow, Confidence: model.ConfidenceMedium, Kind: model.KindDetected, ControlID: "RG-04.C9", Fingerprint: "no-update-tool",
			Recommendation: "Add .github/dependabot.yml or a Renovate configuration.", References: []model.Reference{{Standard: "OpenSSF Scorecard", ID: "Dependency-Update-Tool"}},
		})
	}
	return finish("rg-supply", out, nil), nil
}

func hasUpdateTool(root string) bool {
	names := []string{".github/dependabot.yml", ".github/dependabot.yaml", ".renovaterc", ".renovaterc.json", ".renovaterc.json5", ".pyup.yml"}
	for _, dir := range []string{"", ".github/", ".gitlab/"} {
		names = append(names, dir+"renovate.json", dir+"renovate.json5")
	}
	for _, name := range names {
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	var manifest struct {
		Renovate json.RawMessage `json:"renovate"`
	}
	return json.Unmarshal(readText(filepath.Join(root, "package.json")), &manifest) == nil && len(manifest.Renovate) > 0
}

func displayPath(p string) string {
	if p == "." || p == "" {
		return "(root)"
	}
	return p
}

type configCheck struct{}

func (configCheck) Definition() tools.Definition {
	return define("rg-config", "Release Guard configuration checks", []string{"env-files", "container-defaults"}, tools.StatusTested, "")
}

func (configCheck) Applicable(model.ProjectProfile) (bool, string) { return true, "" }

var (
	envAssignment = regexp.MustCompile(`^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(\S+)`)
	sensitiveKey  = regexp.MustCompile(`(?i)(secret|password|passwd|token|api_?key|app_key|_key$|private|credential|database_url|dsn|signing|encryption)`)
	dockerFrom    = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)`)
	dockerUser    = regexp.MustCompile(`(?i)^\s*USER\s+(\S+)`)
	pipeToShell   = regexp.MustCompile(`(?i)(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b`)
)

func (configCheck) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	ignored := gitignorePatterns(rc.Root)
	for _, rel := range rc.Profile.FilesOf("env") {
		base := path.Base(rel)
		if strings.Contains(base, "example") || strings.Contains(base, "sample") || strings.Contains(base, "template") || strings.HasSuffix(base, ".dist") {
			continue
		}
		content := readText(filepath.Join(rc.Root, filepath.FromSlash(rel)))
		var keys []string
		first := 0
		for i, line := range splitLines(content) {
			m := envAssignment.FindStringSubmatch(line)
			if m == nil || !sensitiveKey.MatchString(m[1]) || strings.Trim(m[2], `"'`) == "" || strings.HasPrefix(m[2], "${") {
				continue
			}
			keys = append(keys, m[1])
			if first == 0 {
				first = i + 1
			}
		}
		if len(keys) == 0 {
			continue
		}
		sev, note := model.SeverityHigh, "and is not covered by .gitignore"
		if discovery.Excluded(rel, ignored) || discovery.Excluded(base, ignored) {
			sev, note = model.SeverityLow, "but is listed in .gitignore; keep it out of images and archives"
		}
		out = append(out, tools.RawFinding{
			RuleID: "rg.config.env-file-secrets", Title: fmt.Sprintf("Environment file %s holds sensitive values %s", rel, note),
			Description: "Sensitive keys with values: " + strings.Join(keys, ", "), Severity: sev, Confidence: model.ConfidenceHigh,
			Kind: model.KindDetected, Path: rel, Line: first, ControlID: "RG-05.C4", CWE: []string{"CWE-538"},
			References:     []model.Reference{{Standard: "CWE", ID: "CWE-538"}},
			Recommendation: "Commit only an example file without values; inject real values at deploy time.", Fingerprint: "env-file:" + rel,
		})
	}
	for _, rel := range rc.Profile.FilesOf("dockerfile") {
		content := readText(filepath.Join(rc.Root, filepath.FromSlash(rel)))
		lines := splitLines(content)
		lastUser, lastFrom := "", 0
		for i, line := range lines {
			if m := dockerFrom.FindStringSubmatch(line); m != nil {
				lastFrom, lastUser = i+1, ""
				image := m[1]
				if image != "scratch" && !strings.Contains(image, "@sha256:") && !strings.HasPrefix(image, "$") {
					name := image[strings.LastIndex(image, "/")+1:]
					if !strings.Contains(name, ":") || strings.HasSuffix(image, ":latest") {
						out = append(out, tools.RawFinding{
							RuleID: "rg.config.docker-unpinned-base", Title: "Base image " + image + " is not pinned to a version or digest",
							Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: rel, Line: i + 1, ControlID: "RG-16.C5",
							Recommendation: "Pin the base image to a version tag and preferably a digest.",
						})
					}
				}
			}
			if m := dockerUser.FindStringSubmatch(line); m != nil {
				lastUser = m[1]
			}
			if pipeToShell.MatchString(line) {
				out = append(out, tools.RawFinding{
					RuleID: "rg.config.pipe-to-shell", Title: "Remote script piped into a shell during the build",
					Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: rel, Line: i + 1, ControlID: "RG-16.C5",
					CWE: []string{"CWE-494"}, References: []model.Reference{{Standard: "CWE", ID: "CWE-494"}},
					Recommendation: "Download a pinned artifact, verify its checksum, then run it.",
				})
			}
		}
		if lastFrom > 0 && (lastUser == "" || lastUser == "root" || lastUser == "0") {
			out = append(out, tools.RawFinding{
				RuleID: "rg.config.docker-root", Title: "Container runs as root", Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh,
				Kind: model.KindDetected, Path: rel, Line: len(lines), ControlID: "RG-16.C5", CWE: []string{"CWE-250"},
				References:     []model.Reference{{Standard: "CWE", ID: "CWE-250"}, {Standard: "CIS Benchmarks", ID: "Docker 4.1", Version: "1.7"}},
				Recommendation: "Create an unprivileged user and switch to it with USER in the final stage.", Fingerprint: "docker-root:" + rel,
			})
		}
	}
	return finish("rg-config", out, nil), nil
}

func gitignorePatterns(root string) []string {
	content := readText(filepath.Join(root, ".gitignore"))
	var out []string
	for _, line := range splitLines(content) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		line = strings.TrimPrefix(line, "/")
		out = append(out, line, "**/"+line)
	}
	return out
}

type docs struct{}

func (docs) Definition() tools.Definition {
	return define("rg-docs", "Release Guard documentation checks", []string{"readme", "license", "security-policy", "changelog", "env-vars", "api-contract"}, tools.StatusTested, "")
}

func (docs) Applicable(model.ProjectProfile) (bool, string) { return true, "" }

var envUsage = regexp.MustCompile(`(?:os\.getenv\(|os\.environ(?:\.get)?\(|os\.environ\[|process\.env\.|process\.env\[|os\.Getenv\(|System\.getenv\(|env::var\(|getenv\(|\benv\(|ENV\[|Environment\.GetEnvironmentVariable\()\s*["']?([A-Z][A-Z0-9_]{2,})`)

func (docs) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	missing := func(rule, title, control string, sev model.Severity, rec string) {
		out = append(out, tools.RawFinding{
			RuleID: rule, Title: title, Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			ControlID: control, Recommendation: rec, Fingerprint: rule,
		})
	}
	readme, ok := exists(rc.Root, "README.md", "README.rst", "README.txt", "README", "readme.md", "Readme.md")
	if !ok {
		missing("rg.docs.missing-readme", "No README at the repository root", "RG-20.C1", model.SeverityHigh, "Add a README covering purpose, installation, configuration, usage and support.")
	} else {
		text := strings.ToLower(string(readText(filepath.Join(rc.Root, readme))))
		if len(text) < 300 {
			out = append(out, tools.RawFinding{
				RuleID: "rg.docs.thin-readme", Title: "README is too short to install or operate the project", Severity: model.SeverityMedium,
				Confidence: model.ConfidenceMedium, Kind: model.KindHeuristic, Path: readme, Line: 1, ControlID: "RG-20.C1", Fingerprint: "thin-readme",
				Recommendation: "Document installation, configuration, usage and how to get help.",
			})
		} else if !strings.Contains(text, "install") && !strings.Contains(text, "getting started") && !strings.Contains(text, "setup") {
			out = append(out, tools.RawFinding{
				RuleID: "rg.docs.readme-no-install", Title: "README has no installation or setup section", Severity: model.SeverityLow,
				Confidence: model.ConfidenceMedium, Kind: model.KindHeuristic, Path: readme, Line: 1, ControlID: "RG-20.C1", Fingerprint: "readme-no-install",
				Recommendation: "Add installation or getting-started instructions.",
			})
		}
	}
	private := rc.Profile.Has(model.TraitPrivate)
	if _, ok := exists(rc.Root, "LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE"); !ok && !private {
		missing("rg.docs.missing-license", "No license file", "RG-19.C1", model.SeverityMedium, "Declare a license (SPDX identifier) in a LICENSE file, or state that the code is proprietary.")
	}
	if _, ok := exists(rc.Root, "SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"); !ok && !private {
		missing("rg.docs.missing-security-policy", "No security policy (SECURITY.md)", "RG-20.C1", model.SeverityLow, "Add SECURITY.md with a private vulnerability reporting channel.")
	}
	if _, ok := exists(rc.Root, "CHANGELOG.md", "CHANGELOG", "CHANGES.md", "HISTORY.md"); !ok {
		missing("rg.docs.missing-changelog", "No changelog", "RG-20.C1", model.SeverityLow, "Maintain CHANGELOG.md, ideally generated from conventional commits.")
	}
	if rc.Profile.Has("api") && len(rc.Profile.FilesOf("openapi")) == 0 && !hasAPI(rc.Profile, "graphql") && !hasAPI(rc.Profile, "grpc") {
		missing("rg.docs.missing-api-contract", "API detected but no OpenAPI, GraphQL or protobuf contract found", "RG-07.C1", model.SeverityMedium, "Publish a machine-readable contract and lint it in CI.")
	}
	used := map[string]string{}
	_ = visit(ctx, rc.Root, rc.Profile.FilesOf("source"), func(rel string, _ []string, content []byte) {
		for _, m := range envUsage.FindAllSubmatch(content, -1) {
			if _, seen := used[string(m[1])]; !seen {
				used[string(m[1])] = rel
			}
		}
	})
	if len(used) > 0 {
		documented := documentationText(rc)
		var undocumented []string
		for name := range used {
			if !strings.Contains(documented, name) {
				undocumented = append(undocumented, name)
			}
		}
		sort.Strings(undocumented)
		if len(undocumented) > 0 {
			out = append(out, tools.RawFinding{
				RuleID: "rg.docs.undocumented-env", Title: fmt.Sprintf("%d environment variable(s) read by the code are not documented", len(undocumented)),
				Description: strings.Join(undocumented, ", "), Severity: model.SeverityLow, Confidence: model.ConfidenceMedium, Kind: model.KindHeuristic,
				Path: used[undocumented[0]], ControlID: "RG-20.C2", Fingerprint: "undocumented-env",
				Recommendation: "List every variable with its purpose and default in the README or an .env.example file.",
			})
		}
	}
	return finish("rg-docs", out, nil), nil
}

func hasAPI(p model.ProjectProfile, kind string) bool {
	for _, a := range p.APIs {
		if a == kind {
			return true
		}
	}
	return false
}

func documentationText(rc tools.RunContext) string {
	var b strings.Builder
	for _, rel := range rc.Profile.FilesOf("markdown") {
		b.Write(readText(filepath.Join(rc.Root, filepath.FromSlash(rel))))
	}
	for _, rel := range rc.Profile.FilesOf("env") {
		b.Write(readText(filepath.Join(rc.Root, filepath.FromSlash(rel))))
	}
	for _, name := range []string{".env.example", ".env.sample", ".env.template", ".env.dist", "env.example", "docker-compose.yml", "compose.yaml"} {
		b.Write(readText(filepath.Join(rc.Root, name)))
	}
	if entries, err := os.ReadDir(filepath.Join(rc.Root, "docs")); err == nil {
		for _, e := range entries {
			b.Write(readText(filepath.Join(rc.Root, "docs", e.Name())))
		}
	}
	return b.String()
}

type testInventory struct{}

func (testInventory) Definition() tools.Definition {
	return define("rg-tests", "Release Guard test inventory", []string{"test-presence"}, tools.StatusTested, "Counts test files per component; never treats volume as proof of quality.")
}

func (testInventory) Applicable(p model.ProjectProfile) (bool, string) {
	if p.SourceFiles == 0 {
		return false, "no source files"
	}
	return true, ""
}

func (testInventory) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	tests, sources := rc.Profile.FilesOf("test"), rc.Profile.FilesOf("source")
	if len(tests) == 0 {
		out = append(out, tools.RawFinding{
			RuleID: "rg.tests.none", Title: fmt.Sprintf("No automated tests found for %d source file(s)", len(sources)),
			Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, ControlID: "RG-10.C1", Fingerprint: "no-tests",
			Recommendation: "Add automated tests for critical paths first, including failure cases, and run them in CI.",
		})
		return finish("rg-tests", out, nil), nil
	}
	if rc.Profile.Monorepo {
		for _, c := range rc.Profile.Components {
			if c.Path == "." || discovery.InIgnoredDir(c.Manifest) {
				continue
			}
			src, tst := countUnder(sources, c.Path), countUnder(tests, c.Path)
			if src > 0 && tst == 0 {
				out = append(out, tools.RawFinding{
					RuleID: "rg.tests.component-untested", Title: fmt.Sprintf("Component %s has %d source file(s) and no tests", c.Path, src),
					Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: c.Manifest, ControlID: "RG-10.C1",
					Recommendation: "Add tests for this component.", Fingerprint: "component-untested:" + c.Path,
				})
			}
		}
	}
	if len(sources) >= 20 && float64(len(tests))/float64(len(sources)) < 0.1 {
		out = append(out, tools.RawFinding{
			RuleID: "rg.tests.low-ratio", Title: fmt.Sprintf("Only %d test file(s) for %d source file(s)", len(tests), len(sources)),
			Severity: model.SeverityLow, Confidence: model.ConfidenceLow, Kind: model.KindHeuristic, ControlID: "RG-10.C1", Fingerprint: "low-test-ratio",
			Recommendation: "Review which critical modules lack tests; file counts are only a coarse signal.",
		})
	}
	return finish("rg-tests", out, nil), nil
}

func countUnder(files []string, dir string) int {
	n := 0
	for _, f := range files {
		if strings.HasPrefix(f, dir+"/") {
			n++
		}
	}
	return n
}
