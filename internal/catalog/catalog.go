package catalog

import (
	_ "embed"
	"fmt"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

//go:embed data/audits.yaml
var auditsYAML []byte

const (
	MethodTool   = "tool"
	MethodNative = "native"
	MethodAgent  = "agent"
	MethodManual = "manual"
)

type Domain struct {
	ID     string  `yaml:"id" json:"id"`
	Name   string  `yaml:"name" json:"name"`
	Weight float64 `yaml:"weight" json:"weight"`
}

type Control struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Method      string   `yaml:"method" json:"method"`
	Tools       []string `yaml:"tools" json:"tools,omitempty"`
	AppliesWhen []string `yaml:"applies_when" json:"applies_when,omitempty"`
	Required    bool     `yaml:"required" json:"required,omitempty"`
	Active      bool     `yaml:"active" json:"active,omitempty"`
	ExecProject bool     `yaml:"exec_project" json:"exec_project,omitempty"`
}

type Audit struct {
	ID            string            `yaml:"id" json:"id"`
	Slug          string            `yaml:"slug" json:"slug"`
	Name          string            `yaml:"name" json:"name"`
	Domain        string            `yaml:"domain" json:"domain"`
	Description   string            `yaml:"description" json:"description"`
	Scope         string            `yaml:"scope" json:"scope"`
	Standards     []model.Reference `yaml:"standards" json:"standards"`
	AppliesWhen   []string          `yaml:"applies_when" json:"applies_when,omitempty"`
	ExecutionRisk string            `yaml:"execution_risk" json:"execution_risk"`
	Success       string            `yaml:"success" json:"success_criteria"`
	Failure       string            `yaml:"failure" json:"failure_criteria"`
	Remediation   string            `yaml:"remediation" json:"remediation"`
	Controls      []Control         `yaml:"controls" json:"controls"`
}

type Catalog struct {
	SchemaVersion string   `yaml:"schema_version" json:"schema_version"`
	Domains       []Domain `yaml:"domains" json:"domains"`
	Audits        []Audit  `yaml:"audits" json:"audits"`
}

var (
	once    sync.Once
	loaded  *Catalog
	loadErr error
)

func Load() (*Catalog, error) {
	once.Do(func() {
		var c Catalog
		if err := yaml.Unmarshal(auditsYAML, &c); err != nil {
			loadErr = fmt.Errorf("parse audit catalog: %w", err)
			return
		}
		for i := range c.Audits {
			if c.Audits[i].ExecutionRisk == "" {
				c.Audits[i].ExecutionRisk = "passive"
			}
		}
		if err := c.validate(); err != nil {
			loadErr = err
			return
		}
		loaded = &c
	})
	return loaded, loadErr
}

func MustLoad() *Catalog {
	c, err := Load()
	if err != nil {
		panic(err)
	}
	return c
}

func (c *Catalog) validate() error {
	domains := map[string]bool{}
	for _, d := range c.Domains {
		domains[d.ID] = true
	}
	seen := map[string]bool{}
	for _, a := range c.Audits {
		if seen[a.ID] || seen[a.Slug] {
			return fmt.Errorf("duplicate audit %s/%s", a.ID, a.Slug)
		}
		seen[a.ID], seen[a.Slug] = true, true
		if !domains[a.Domain] {
			return fmt.Errorf("audit %s references unknown domain %q", a.ID, a.Domain)
		}
		for _, ctl := range a.Controls {
			if seen[ctl.ID] {
				return fmt.Errorf("duplicate control %s", ctl.ID)
			}
			seen[ctl.ID] = true
			if !strings.HasPrefix(ctl.ID, a.ID+".") {
				return fmt.Errorf("control %s does not belong to %s", ctl.ID, a.ID)
			}
			switch ctl.Method {
			case MethodTool, MethodNative:
				if len(ctl.Tools) == 0 {
					return fmt.Errorf("control %s needs at least one tool", ctl.ID)
				}
			case MethodAgent, MethodManual:
			default:
				return fmt.Errorf("control %s has unknown method %q", ctl.ID, ctl.Method)
			}
		}
	}
	return nil
}

func (c *Catalog) Audit(key string) (Audit, bool) {
	k := strings.ToLower(key)
	for _, a := range c.Audits {
		if strings.ToLower(a.ID) == k || a.Slug == k {
			return a, true
		}
	}
	return Audit{}, false
}

func (c *Catalog) Domain(id string) (Domain, bool) {
	for _, d := range c.Domains {
		if d.ID == id {
			return d, true
		}
	}
	return Domain{}, false
}

func (c *Catalog) Control(id string) (Audit, Control, bool) {
	for _, a := range c.Audits {
		for _, ctl := range a.Controls {
			if ctl.ID == id {
				return a, ctl, true
			}
		}
	}
	return Audit{}, Control{}, false
}

func (c *Catalog) Slugs() []string {
	out := make([]string, 0, len(c.Audits))
	for _, a := range c.Audits {
		out = append(out, a.Slug)
	}
	return out
}

func Applies(conditions []string, p model.ProjectProfile) (bool, string) {
	if len(conditions) == 0 {
		return true, ""
	}
	for _, cond := range conditions {
		if lang, ok := strings.CutPrefix(cond, "lang:"); ok {
			for _, l := range p.Languages {
				if l.Name == lang {
					return true, ""
				}
			}
			continue
		}
		if p.Has(cond) {
			return true, ""
		}
	}
	return false, "project has none of: " + strings.Join(conditions, ", ")
}
