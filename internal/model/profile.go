package model

type LanguageStat struct {
	Name  string `json:"name"`
	Files int    `json:"files"`
}

type Component struct {
	Path           string   `json:"path"`
	Ecosystem      string   `json:"ecosystem"`
	Manifest       string   `json:"manifest"`
	Lockfiles      []string `json:"lockfiles,omitempty"`
	PackageManager string   `json:"package_manager,omitempty"`
	Frameworks     []string `json:"frameworks,omitempty"`
	Kinds          []string `json:"kinds,omitempty"`
	Runtime        string   `json:"runtime,omitempty"`
	Dependencies   int      `json:"dependencies"`
}

// TraitPrivate is set by the --private flag of the operator, never by the project.
const TraitPrivate = "private"

// TraitPublic marks controls that only matter for open-source projects; it is absent with --private.
const TraitPublic = "public"

type ProjectProfile struct {
	Name           string              `json:"name"`
	Root           string              `json:"root"`
	Languages      []LanguageStat      `json:"languages"`
	Components     []Component         `json:"components"`
	Monorepo       bool                `json:"monorepo"`
	Infrastructure []string            `json:"infrastructure,omitempty"`
	CI             []string            `json:"ci,omitempty"`
	APIs           []string            `json:"apis,omitempty"`
	Databases      []string            `json:"databases,omitempty"`
	TestFrameworks []string            `json:"test_frameworks,omitempty"`
	TestFiles      int                 `json:"test_files"`
	SourceFiles    int                 `json:"source_files"`
	Docs           []string            `json:"docs,omitempty"`
	Sensitive      []string            `json:"sensitive_features,omitempty"`
	Traits         []string            `json:"traits"`
	Truncated      bool                `json:"truncated,omitempty"`
	Files          map[string][]string `json:"-"`
}

func (p ProjectProfile) Has(trait string) bool {
	for _, t := range p.Traits {
		if t == trait {
			return true
		}
	}
	return false
}

func (p ProjectProfile) FilesOf(group string) []string {
	return p.Files[group]
}
