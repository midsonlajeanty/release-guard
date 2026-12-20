package discovery

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

const headProbeSize = 4096

var maxFiles = 250000

const (
	GroupShell      = "shell"
	GroupDockerfile = "dockerfile"
	GroupWorkflow   = "github-workflow" //nolint:gosec // group name, not a credential
	GroupTerraform  = "terraform"
	GroupKubernetes = "kubernetes"
	GroupCompose    = "compose"
	GroupHelm       = "helm"
	GroupPython     = "python"
	GroupRuby       = "ruby"
	GroupPubspec    = "pubspec"
	GroupCpp        = "c-cpp"
	GroupDotnet     = "dotnet-project"
	GroupSwift      = "swift"
	GroupArtisan    = "laravel-artisan"
	GroupSource     = "source"
	GroupTest       = "test"
	GroupOpenAPI    = "openapi"
	GroupHTML       = "html"
	GroupEnv        = "env"
	GroupMarkdown   = "markdown"
	GroupYAML       = "yaml"
	GroupGo         = "go"
	GroupMigration  = "sql-migration"

	GroupImportRules = "import-contracts"
	GroupLayerRules  = "layer-rules"
	GroupProseRules  = "prose-rules"
	GroupDjango      = "django-manage"
	GroupMutmut      = "mutmut-config"
	GroupMypyConfig  = "mypy-config"
	GroupTSConfig    = "tsconfig"
	GroupPitest      = "pitest-config"
	GroupStryker     = "stryker-config"
	GroupPlaywright  = "playwright-config"
	GroupPsalm       = "psalm-config"
	GroupPHPCS       = "phpcs-config"
)

type Options struct {
	Exclude []string
}

func Discover(root string, opts Options) (model.ProjectProfile, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return model.ProjectProfile{}, err
	}
	if fi, err := os.Stat(abs); err != nil {
		return model.ProjectProfile{}, err
	} else if !fi.IsDir() {
		return model.ProjectProfile{}, &fs.PathError{Op: "discover", Path: abs, Err: fs.ErrInvalid}
	}
	d := &discoverer{
		root:   abs,
		opts:   opts,
		langs:  map[string]int{},
		traits: map[string]bool{},
		files:  map[string][]string{},
		sets:   map[string]map[string]bool{},
	}
	if err := d.walk(); err != nil {
		return model.ProjectProfile{}, err
	}
	return d.profile(), nil
}

type discoverer struct {
	root       string
	opts       Options
	langs      map[string]int
	traits     map[string]bool
	files      map[string][]string
	sets       map[string]map[string]bool
	components []model.Component
	count      int
	truncated  bool
}

func (d *discoverer) add(set, value string) {
	if d.sets[set] == nil {
		d.sets[set] = map[string]bool{}
	}
	d.sets[set][value] = true
}

func (d *discoverer) list(set string) []string {
	out := make([]string, 0, len(d.sets[set]))
	for v := range d.sets[set] {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func (d *discoverer) walk() error {
	return filepath.WalkDir(d.root, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(d.root, p)
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if rel != "." && (ignoredDirs[entry.Name()] || Excluded(rel, d.opts.Exclude)) {
				return filepath.SkipDir
			}
			d.classifyDir(rel, entry.Name())
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		if Excluded(rel, d.opts.Exclude) {
			return nil
		}
		d.count++
		if d.count > maxFiles {
			d.truncated = true
			return filepath.SkipAll
		}
		d.classifyFile(p, rel, entry.Name())
		return nil
	})
}

func (d *discoverer) classifyDir(rel, name string) {
	lower := strings.ToLower(rel)
	switch {
	case strings.HasSuffix(lower, "/adr") || lower == "adr" || strings.HasSuffix(lower, "docs/decisions"):
		d.add("docs", "adr")
	case lower == "docs" || lower == "doc":
		d.add("docs", "docs-directory")
	case name == "migrations" || strings.HasSuffix(lower, "db/migrate") || name == "alembic":
		d.add("databases", "migrations")
		d.traits["database"] = true
	}
}

var composeName = regexp.MustCompile(`^(docker-)?compose(\.[\w-]+)?\.ya?ml$`)

var testNamePattern = regexp.MustCompile(`(?i)(^test_.*\.py$|_test\.(py|go|rb|exs)$|\.(test|spec)\.[cm]?[jt]sx?$|Tests?\.(java|kt|cs|php|swift)$|_spec\.rb$|_test\.dart$)`)

func IsTestFile(rel string) bool { return isTestPath(rel, path.Base(rel)) }

func isTestPath(rel, name string) bool {
	if testNamePattern.MatchString(name) {
		return true
	}
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		switch strings.ToLower(seg) {
		case "test", "tests", "__tests__", "spec", "specs", "e2e", "testing":
			return true
		}
	}
	return false
}

func (d *discoverer) classifyFile(abs, rel, name string) {
	ext := strings.ToLower(filepath.Ext(name))
	lowerName := strings.ToLower(name)
	if lang, ok := languageByExt[ext]; ok {
		d.langs[lang]++
		if sourceLanguages[lang] {
			if isTestPath(rel, name) {
				d.files[GroupTest] = append(d.files[GroupTest], rel)
			} else {
				d.files[GroupSource] = append(d.files[GroupSource], rel)
			}
		}
		switch lang {
		case "Python":
			d.files[GroupPython] = append(d.files[GroupPython], rel)
		case "Swift":
			d.files[GroupSwift] = append(d.files[GroupSwift], rel)
		case "C", "C++":
			d.files[GroupCpp] = append(d.files[GroupCpp], rel)
		case "Ruby":
			d.files[GroupRuby] = append(d.files[GroupRuby], rel)
		case "Go":
			d.files[GroupGo] = append(d.files[GroupGo], rel)
		case "Shell":
			d.files[GroupShell] = append(d.files[GroupShell], rel)
			d.traits["shell"] = true
		case "HTML", "Vue", "Svelte", "Astro":
			d.files[GroupHTML] = append(d.files[GroupHTML], rel)
			d.traits["web-ui"] = true
		case "HCL":
			if ext == ".tf" {
				d.files[GroupTerraform] = append(d.files[GroupTerraform], rel)
				d.add("infra", "terraform")
				d.traits["iac"] = true
			}
		case "SQL":
			d.add("databases", "sql")
			d.traits["database"] = true
			if isMigration(rel, name) {
				d.files[GroupMigration] = append(d.files[GroupMigration], rel)
			}
		}
	}
	switch {
	case lowerName == "dockerfile" || strings.HasPrefix(lowerName, "dockerfile.") || strings.HasSuffix(lowerName, ".dockerfile") || lowerName == "containerfile":
		d.files[GroupDockerfile] = append(d.files[GroupDockerfile], rel)
		d.add("infra", "docker")
		d.traits["containers"] = true
	case composeName.MatchString(lowerName):
		d.files[GroupCompose] = append(d.files[GroupCompose], rel)
		d.add("infra", "docker-compose")
		d.traits["containers"] = true
		d.detectPostgres(abs)
	case strings.HasPrefix(rel, ".github/workflows/") && (ext == ".yml" || ext == ".yaml"):
		d.files[GroupWorkflow] = append(d.files[GroupWorkflow], rel)
		d.add("ci", "github-actions")
		d.traits["ci"] = true
		d.traits["github-actions"] = true
	case rel == ".gitlab-ci.yml":
		d.add("ci", "gitlab-ci")
		d.traits["ci"] = true
	case lowerName == "jenkinsfile":
		d.add("ci", "jenkins")
		d.traits["ci"] = true
	case rel == ".circleci/config.yml":
		d.add("ci", "circleci")
		d.traits["ci"] = true
	case lowerName == "azure-pipelines.yml" || lowerName == "bitbucket-pipelines.yml":
		d.add("ci", strings.TrimSuffix(lowerName, ".yml"))
		d.traits["ci"] = true
	case lowerName == "chart.yaml":
		d.files[GroupHelm] = append(d.files[GroupHelm], rel)
		d.add("infra", "helm")
		d.traits["kubernetes"] = true
	case name == ".importlinter" || name == "setup.cfg" || name == "pyproject.toml":
		content := readSmall(abs)
		if name != ".importlinter" && mypyConfig.Match(content) {
			d.files[GroupMypyConfig] = append(d.files[GroupMypyConfig], rel)
			d.traits[GroupMypyConfig] = true
		}
		if name != ".importlinter" && mutmutConfig.Match(content) {
			d.files[GroupMutmut] = append(d.files[GroupMutmut], rel)
			d.traits[GroupMutmut] = true
		}
		if importContracts.Match(content) {
			d.files[GroupImportRules] = append(d.files[GroupImportRules], rel)
			d.traits[GroupImportRules] = true
		}
	case name == "tsconfig.json":
		d.files[GroupTSConfig] = append(d.files[GroupTSConfig], rel)
		d.traits[GroupTSConfig] = true
	case name == "mypy.ini" || name == ".mypy.ini":
		d.files[GroupMypyConfig] = append(d.files[GroupMypyConfig], rel)
		d.traits[GroupMypyConfig] = true
	case name == "deptrac.yaml" || name == "deptrac.php":
		d.files[GroupLayerRules] = append(d.files[GroupLayerRules], rel)
		d.traits[GroupLayerRules] = true
	case playwrightConfig.MatchString(name):
		d.files[GroupPlaywright] = append(d.files[GroupPlaywright], rel)
		d.traits[GroupPlaywright] = true
	case name == "psalm.xml" || name == "psalm.xml.dist":
		d.files[GroupPsalm] = append(d.files[GroupPsalm], rel)
		d.traits[GroupPsalm] = true
	case name == "phpcs.xml" || name == "phpcs.xml.dist" || name == ".phpcs.xml" || name == ".phpcs.xml.dist":
		d.files[GroupPHPCS] = append(d.files[GroupPHPCS], rel)
		d.traits[GroupPHPCS] = true
	case name == "artisan" && bytes.Contains(readSmall(abs), []byte("Illuminate")):
		d.files[GroupArtisan] = append(d.files[GroupArtisan], rel)
		d.traits[GroupArtisan] = true
	case name == "manage.py" && bytes.Contains(readSmall(abs), []byte("DJANGO_SETTINGS_MODULE")):
		d.files[GroupDjango] = append(d.files[GroupDjango], rel)
		d.traits[GroupDjango] = true
	case strykerConfig.MatchString(name):
		d.files[GroupStryker] = append(d.files[GroupStryker], rel)
		d.traits[GroupStryker] = true
	case name == ".vale.ini" || name == "_vale.ini" || name == "vale.ini":
		d.files[GroupProseRules] = append(d.files[GroupProseRules], rel)
		d.traits[GroupProseRules] = true
	case lowerName == "schema.prisma":
		d.add("databases", "prisma")
		d.traits["database"] = true
		d.detectPostgres(abs)
	case lowerName == ".env" || strings.HasPrefix(lowerName, ".env."):
		d.files[GroupEnv] = append(d.files[GroupEnv], rel)
		d.detectPostgres(abs)
	case ext == ".graphql" || ext == ".gql":
		d.add("apis", "graphql")
		d.traits["api"] = true
	case ext == ".proto":
		d.add("apis", "grpc")
		d.traits["api"] = true
	case ext == ".md" || ext == ".mdx":
		d.files[GroupMarkdown] = append(d.files[GroupMarkdown], rel)
	}
	if !strings.Contains(rel, "/") {
		for _, doc := range []string{"readme", "changelog", "contributing", "security", "license", "code_of_conduct", "agents"} {
			if strings.HasPrefix(lowerName, doc) {
				d.add("docs", doc)
			}
		}
	}
	if ext == ".yaml" || ext == ".yml" {
		d.files[GroupYAML] = append(d.files[GroupYAML], rel)
	}
	if (ext == ".yaml" || ext == ".yml" || ext == ".json") && !strings.HasPrefix(rel, ".github/") {
		d.probeStructured(abs, rel, ext)
	}
	d.detectManifest(abs, rel, name)
}

const postgresClient = "PostgreSQL client"

var (
	postgresHint     = regexp.MustCompile(`(?im)(image:\s*["']?[\w./-]*(postgres|postgis|timescaledb)|provider\s*=\s*"postgres|DB_CONNECTION\s*=\s*"?pgsql|postgres(ql)?(\+\w+)?://)`)
	strykerConfig    = regexp.MustCompile(`^\.?stryker\.conf(ig)?\.(json|[cm]?js)$`)
	playwrightConfig = regexp.MustCompile(`^playwright\.config\.[cm]?[jt]s$`)
	mypyConfig       = regexp.MustCompile(`(?m)^\s*\[(tool\.mypy|mypy)\]`)
	mutmutConfig     = regexp.MustCompile(`(?m)^\s*\[(tool\.)?mutmut\]`)
	importContracts  = regexp.MustCompile(`(?m)^\s*\[(tool\.)?importlinter\]`)
	flywayMigration  = regexp.MustCompile(`^[VU]\d[\w.]*__.+\.sql$`)
)

func (d *discoverer) detectPostgres(abs string) {
	if postgresHint.Match(readSmall(abs)) {
		d.traits["postgresql"] = true
	}
}

func isMigration(rel, name string) bool {
	if flywayMigration.MatchString(name) {
		return true
	}
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		switch strings.ToLower(seg) {
		case "migrations", "migration", "migrate":
			return true
		}
	}
	return false
}

func readHead(abs string, n int) []byte {
	f, err := os.Open(abs)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, n)
	k, _ := io.ReadFull(f, buf)
	return buf[:k]
}

var (
	openAPIHead = regexp.MustCompile(`(?m)^\s*\{?\s*["']?(openapi|swagger)["']?\s*:`)
	k8sKind     = regexp.MustCompile(`(?m)^kind:\s*(Deployment|StatefulSet|DaemonSet|Pod|Service|Ingress|Job|CronJob|ConfigMap|Secret|Role|ClusterRole|NetworkPolicy|ReplicaSet)\s*$`)
	k8sAPI      = regexp.MustCompile(`(?m)^apiVersion:\s*\S+`)
)

func (d *discoverer) probeStructured(abs, rel, ext string) {
	head := readHead(abs, headProbeSize)
	if openAPIHead.Match(head) {
		d.files[GroupOpenAPI] = append(d.files[GroupOpenAPI], rel)
		d.add("apis", "openapi")
		d.traits["api"] = true
		return
	}
	if ext != ".json" && k8sAPI.Match(head) && k8sKind.Match(head) && !strings.Contains(rel, "/templates/") {
		d.files[GroupKubernetes] = append(d.files[GroupKubernetes], rel)
		d.add("infra", "kubernetes")
		d.traits["kubernetes"] = true
		d.traits["iac"] = true
	}
}

func readSmall(abs string) []byte {
	fi, err := os.Stat(abs)
	if err != nil || fi.Size() > 4<<20 {
		return nil
	}
	b, _ := os.ReadFile(abs)
	return b
}

func (d *discoverer) detectManifest(abs, rel, name string) {
	dir := path.Dir(rel)
	var eco, pm, runtime string
	var deps []string
	var textMatch []byte
	switch name {
	case "package.json":
		if strings.Contains(rel, "node_modules/") {
			return
		}
		eco, pm = "npm", "npm"
		var pkg struct {
			Name            string            `json:"name"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
			Workspaces      json.RawMessage   `json:"workspaces"`
			PackageManager  string            `json:"packageManager"`
			Engines         map[string]string `json:"engines"`
		}
		if err := json.Unmarshal(readSmall(abs), &pkg); err == nil {
			for k := range pkg.Dependencies {
				deps = append(deps, k)
			}
			for k := range pkg.DevDependencies {
				deps = append(deps, k)
			}
			if len(pkg.Workspaces) > 0 {
				d.traits["monorepo"] = true
			}
			if pkg.PackageManager != "" {
				pm = strings.SplitN(pkg.PackageManager, "@", 2)[0]
			}
			if v := pkg.Engines["node"]; v != "" {
				runtime = "node " + v
			}
		}
	case "deno.json", "deno.jsonc":
		eco, pm, runtime = "npm", "deno", "deno"
	case "pyproject.toml", "setup.py", "setup.cfg", "Pipfile":
		eco, pm = "pypi", "pip"
		content := readSmall(abs)
		deps = pythonDeps(content)
		if bytes.Contains(content, []byte("[tool.poetry")) {
			pm = "poetry"
		} else if bytes.Contains(content, []byte("[tool.uv")) {
			pm = "uv"
		}
	case "requirements.txt", "requirements-dev.txt", "requirements.in":
		eco, pm = "pypi", "pip"
		deps = requirementsDeps(readSmall(abs))
	case "composer.json":
		eco, pm = "packagist", "composer"
		var c struct {
			Require    map[string]string `json:"require"`
			RequireDev map[string]string `json:"require-dev"`
		}
		if err := json.Unmarshal(readSmall(abs), &c); err == nil {
			for k, v := range c.Require {
				if k == "php" {
					runtime = "php " + v
					continue
				}
				deps = append(deps, k)
			}
			for k := range c.RequireDev {
				deps = append(deps, k)
			}
		}
	case "go.mod":
		eco, pm = "go", "go"
		deps, runtime = goModDeps(readSmall(abs))
	case "Cargo.toml":
		eco, pm = "cargo", "cargo"
		deps = tomlSectionKeys(readSmall(abs), "dependencies")
	case "pom.xml":
		eco, pm = "maven", "maven"
		textMatch = readSmall(abs)
		deps = regexAll(textMatch, `<artifactId>([^<]+)</artifactId>`)
		if slices.Contains(deps, "pitest-maven") {
			d.files[GroupPitest] = append(d.files[GroupPitest], rel)
			d.traits[GroupPitest] = true
		}
	case "build.gradle", "build.gradle.kts":
		eco, pm = "maven", "gradle"
		textMatch = readSmall(abs)
		deps = regexAll(textMatch, `["']([\w.\-]+:[\w.\-]+)(?::[^"']*)?["']`)
	case "Gemfile":
		eco, pm = "rubygems", "bundler"
		deps = regexAll(readSmall(abs), `(?m)^\s*gem\s+["']([^"']+)["']`)
	case "pubspec.yaml":
		eco, pm = "pub", "pub"
		d.files[GroupPubspec] = append(d.files[GroupPubspec], rel)
		d.traits[GroupPubspec] = true
		textMatch = readSmall(abs)
		deps = regexAll(textMatch, `(?m)^  ([a-z_][a-z0-9_]*):`)
	default:
		if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") {
			d.files[GroupDotnet] = append(d.files[GroupDotnet], rel)
			d.traits[GroupDotnet] = true
			eco, pm = "nuget", "dotnet"
			textMatch = readSmall(abs)
			deps = regexAll(textMatch, `PackageReference\s+Include="([^"]+)"`)
		} else {
			return
		}
	}
	comp := model.Component{Path: dir, Ecosystem: eco, Manifest: rel, PackageManager: pm, Runtime: runtime, Dependencies: len(deps)}
	for _, lf := range lockfilesByEcosystem[eco] {
		if _, err := os.Stat(filepath.Join(d.root, filepath.FromSlash(dir), lf)); err == nil {
			comp.Lockfiles = append(comp.Lockfiles, path.Join(dir, lf))
			switch lf {
			case "yarn.lock":
				comp.PackageManager = "yarn"
			case "pnpm-lock.yaml":
				comp.PackageManager = "pnpm"
			case "bun.lock", "bun.lockb":
				comp.PackageManager = "bun"
			case "uv.lock":
				comp.PackageManager = "uv"
			case "poetry.lock":
				comp.PackageManager = "poetry"
			}
		}
	}
	frameworks, kinds := map[string]bool{}, map[string]bool{}
	for _, r := range frameworkRules[eco] {
		if !depMatches(eco, r.dep, deps, textMatch) {
			continue
		}
		frameworks[r.framework] = true
		for _, k := range r.kinds {
			kinds[k] = true
		}
		for _, t := range r.traits {
			d.traits[t] = true
			if t == "tests" {
				d.add("tests", r.framework)
			}
			if t == "database" {
				d.add("databases", r.framework)
				if r.framework == postgresClient {
					d.traits["postgresql"] = true
				}
			}
			if t == "auth" || t == "payments" || t == "llm" || t == "file-upload" {
				d.add("sensitive", t+":"+r.framework)
			}
		}
	}
	comp.Frameworks = keys(frameworks)
	comp.Kinds = keys(kinds)
	for _, existing := range d.components {
		if existing.Path == comp.Path && existing.Ecosystem == comp.Ecosystem {
			return
		}
	}
	d.components = append(d.components, comp)
}

func depMatches(eco, dep string, deps []string, text []byte) bool {
	switch eco {
	case "maven", "nuget", "pub":
		if text != nil && bytes.Contains(bytes.ToLower(text), []byte(strings.ToLower(dep))) {
			return true
		}
		for _, d := range deps {
			if strings.Contains(strings.ToLower(d), strings.ToLower(dep)) {
				return true
			}
		}
		return false
	case "go":
		for _, d := range deps {
			if d == dep || strings.HasPrefix(d, dep+"/") {
				return true
			}
		}
		return false
	default:
		for _, d := range deps {
			if strings.EqualFold(d, dep) {
				return true
			}
		}
		return false
	}
}

var pyName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)`)

func requirementsDeps(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if m := pyName.FindStringSubmatch(line); m != nil {
			out = append(out, normalizePy(m[1]))
		}
	}
	return out
}

func normalizePy(n string) string {
	return strings.ReplaceAll(strings.ToLower(n), "_", "-")
}

var quoted = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ][^"']*)?["']`)

func pythonDeps(b []byte) []string {
	var out []string
	for _, m := range quoted.FindAllSubmatch(b, -1) {
		out = append(out, normalizePy(string(m[1])))
	}
	for _, k := range tomlSectionKeys(b, "dependencies") {
		out = append(out, normalizePy(k))
	}
	return out
}

func tomlSectionKeys(b []byte, contains string) []string {
	var out []string
	in := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	keyRe := regexp.MustCompile(`^([A-Za-z0-9_\-]+)\s*=`)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			in = strings.Contains(line, contains)
			continue
		}
		if in {
			if m := keyRe.FindStringSubmatch(line); m != nil && m[1] != "python" {
				out = append(out, m[1])
			}
		}
	}
	return out
}

func goModDeps(b []byte) ([]string, string) {
	var deps []string
	var runtime string
	in := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "go "):
			runtime = "go " + strings.TrimSpace(strings.TrimPrefix(line, "go "))
		case line == "require (":
			in = true
		case line == ")":
			in = false
		case strings.HasPrefix(line, "require "):
			if f := strings.Fields(strings.TrimPrefix(line, "require ")); len(f) > 0 {
				deps = append(deps, f[0])
			}
		case in:
			if f := strings.Fields(line); len(f) > 0 && !strings.HasPrefix(f[0], "//") {
				deps = append(deps, f[0])
			}
		}
	}
	return deps, runtime
}

func regexAll(b []byte, expr string) []string {
	var out []string
	for _, m := range regexp.MustCompile(expr).FindAllSubmatch(b, -1) {
		out = append(out, string(m[1]))
	}
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (d *discoverer) profile() model.ProjectProfile {
	p := model.ProjectProfile{
		Name:           filepath.Base(d.root),
		Root:           d.root,
		Truncated:      d.truncated,
		Components:     d.components,
		Infrastructure: d.list("infra"),
		CI:             d.list("ci"),
		APIs:           d.list("apis"),
		Databases:      d.list("databases"),
		TestFrameworks: d.list("tests"),
		Docs:           d.list("docs"),
		Sensitive:      d.list("sensitive"),
		Files:          d.files,
		TestFiles:      len(d.files[GroupTest]),
		SourceFiles:    len(d.files[GroupSource]),
	}
	for lang, n := range d.langs {
		p.Languages = append(p.Languages, model.LanguageStat{Name: lang, Files: n})
	}
	sort.Slice(p.Languages, func(i, j int) bool {
		if p.Languages[i].Files != p.Languages[j].Files {
			return p.Languages[i].Files > p.Languages[j].Files
		}
		return p.Languages[i].Name < p.Languages[j].Name
	})
	sort.Slice(p.Components, func(i, j int) bool { return p.Components[i].Manifest < p.Components[j].Manifest })
	if len(d.components) > 1 {
		dirs := map[string]bool{}
		for _, c := range d.components {
			dirs[c.Path] = true
		}
		if len(dirs) > 1 {
			d.traits["monorepo"] = true
		}
	}
	p.Monorepo = d.traits["monorepo"]
	if p.TestFiles > 0 {
		d.traits["tests"] = true
	}
	if p.SourceFiles > 0 {
		d.traits["source"] = true
	}
	if len(d.components) > 0 {
		d.traits["dependencies"] = true
	}
	if len(p.Docs) > 0 {
		d.traits["docs"] = true
	}
	d.traits["repository"] = true
	p.Traits = keys(d.traits)
	return p
}
