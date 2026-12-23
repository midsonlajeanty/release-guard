package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

const (
	FileName       = "releaseguard.yaml"
	CurrentVersion = 1
	maxConfigBytes = 1 << 20
)

var (
	ErrNotFound = errors.New("no releaseguard.yaml found")
	ErrInvalid  = errors.New("invalid configuration")
)

type Project struct {
	Name  string `yaml:"name,omitempty" json:"name,omitempty"`
	Owner string `yaml:"owner,omitempty" json:"owner,omitempty"`
}

type Audits struct {
	Include   []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude   []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Mandatory []string `yaml:"mandatory,omitempty" json:"mandatory,omitempty"`
}

func (a Audits) LeavesOut(audit catalog.Audit) string {
	names := func(s string) bool { return s == audit.Slug || s == audit.ID }
	switch {
	case slices.ContainsFunc(a.Exclude, names):
		return "excluded by releaseguard.yaml"
	case len(a.Include) > 0 && !slices.ContainsFunc(a.Include, names):
		return "not included by releaseguard.yaml"
	}
	return ""
}

type SemgrepOptions struct {
	RegistryRulesets []string `yaml:"registry_rulesets,omitempty" json:"registry_rulesets,omitempty"`
}

type GitleaksOptions struct {
	History bool `yaml:"history,omitempty" json:"history,omitempty"`
}

type Tools struct {
	Disabled []string        `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	Timeout  string          `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Semgrep  SemgrepOptions  `yaml:"semgrep,omitempty" json:"semgrep,omitempty"`
	Gitleaks GitleaksOptions `yaml:"gitleaks,omitempty" json:"gitleaks,omitempty"`
}

type Thresholds struct {
	MaxOpen     map[string]int `yaml:"max_open,omitempty" json:"max_open,omitempty"`
	MinScore    *float64       `yaml:"min_score,omitempty" json:"min_score,omitempty"`
	MinCoverage *float64       `yaml:"min_coverage,omitempty" json:"min_coverage,omitempty"`
}

type Target struct {
	Name string `yaml:"name" json:"name"`
	URL  string `yaml:"url" json:"url"`
}

type Reports struct {
	Formats []string `yaml:"formats,omitempty" json:"formats,omitempty"`
	Output  string   `yaml:"output,omitempty" json:"output,omitempty"`
}

type Config struct {
	Version     int                    `yaml:"version" json:"version"`
	Project     Project                `yaml:"project,omitempty" json:"project,omitempty"`
	Profile     string                 `yaml:"profile,omitempty" json:"profile,omitempty"`
	Exclude     []string               `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Audits      Audits                 `yaml:"audits,omitempty" json:"audits,omitempty"`
	Tools       Tools                  `yaml:"tools,omitempty" json:"tools,omitempty"`
	Thresholds  Thresholds             `yaml:"thresholds,omitempty" json:"thresholds,omitempty"`
	Network     string                 `yaml:"network,omitempty" json:"network,omitempty"`
	TestCommand []string               `yaml:"test_command,omitempty" json:"test_command,omitempty"`
	Targets     []Target               `yaml:"targets,omitempty" json:"targets,omitempty"`
	Reports     Reports                `yaml:"reports,omitempty" json:"reports,omitempty"`
	Exceptions  []model.RiskAcceptance `yaml:"exceptions,omitempty" json:"exceptions,omitempty"`

	Path string `yaml:"-" json:"-"`
	Hash string `yaml:"-" json:"-"`
}

func Default() *Config {
	return &Config{Version: CurrentVersion, Hash: "default"}
}

func Find(root, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	for _, name := range []string{FileName, "releaseguard.yml", ".releaseguard.yaml"} {
		p := filepath.Join(root, name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", ErrNotFound
}

func Load(root, explicit string) (*Config, error) {
	p, err := Find(root, explicit)
	if errors.Is(err, ErrNotFound) {
		return Default(), nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalid, p, maxConfigBytes)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	cfg.Path = p
	return cfg, nil
}

func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: invalid YAML: %w", ErrInvalid, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	cfg.Hash = hex.EncodeToString(sum[:])[:16]
	return &cfg, nil
}

var registryRuleset = regexp.MustCompile(`^(p|r)/[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`)

var knownProfiles = map[string]bool{"quick": true, "standard": true, "comprehensive": true, "production": true, "high-assurance": true, "custom": true}

var knownFormats = map[string]bool{"terminal": true, "md": true, "markdown": true, "json": true, "html": true, "sarif": true, "junit": true}

func (c *Config) Validate() error {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	if c.Version != CurrentVersion {
		add("version must be %d (got %d)", CurrentVersion, c.Version)
	}
	if c.Profile != "" && !knownProfiles[c.Profile] {
		add("unknown profile %q", c.Profile)
	}
	for _, r := range c.Tools.Semgrep.RegistryRulesets {
		if !registryRuleset.MatchString(r) {
			add("tools.semgrep.registry_rulesets: %q is not a Semgrep registry id (p/<name> or r/<rule>)", r)
		}
	}
	cat := catalog.MustLoad()
	for _, group := range [][]string{c.Audits.Include, c.Audits.Exclude, c.Audits.Mandatory} {
		for _, s := range group {
			if _, ok := cat.Audit(s); !ok {
				add("unknown audit %q (valid: %s)", s, strings.Join(cat.Slugs(), ", "))
			}
		}
	}
	for sev, n := range c.Thresholds.MaxOpen {
		if _, ok := model.ParseSeverity(sev); !ok {
			add("thresholds.max_open: unknown severity %q", sev)
		}
		if n < 0 {
			add("thresholds.max_open.%s: %d is negative", sev, n)
		}
	}
	if s := c.Thresholds.MinScore; s != nil && (*s < 0 || *s > 100) {
		add("thresholds.min_score must be between 0 and 100")
	}
	if cv := c.Thresholds.MinCoverage; cv != nil && (*cv < 0 || *cv > 1) {
		add("thresholds.min_coverage must be between 0 and 1")
	}
	switch c.Network {
	case "", model.NetworkOff, model.NetworkMetadata:
	default:
		add("network must be %q or %q", model.NetworkOff, model.NetworkMetadata)
	}
	if c.Tools.Timeout != "" {
		if _, err := time.ParseDuration(c.Tools.Timeout); err != nil {
			add("tools.timeout: %v", err)
		}
	}
	if len(c.TestCommand) == 1 && strings.ContainsAny(c.TestCommand[0], " ;|&$`") {
		add("test_command must be an argument list, not a shell string")
	}
	for _, f := range c.Reports.Formats {
		if !knownFormats[f] {
			add("reports.formats: unknown format %q", f)
		}
	}
	for _, t := range c.Targets {
		if t.Name == "" || t.URL == "" {
			add("targets entries need name and url")
		}
	}
	ids := map[string]bool{}
	for i, e := range c.Exceptions {
		where := fmt.Sprintf("exceptions[%d]", i)
		if e.ID == "" {
			add("%s: id is required", where)
		} else if ids[e.ID] {
			add("%s: duplicate id %q", where, e.ID)
		}
		ids[e.ID] = true
		if strings.TrimSpace(e.Justification) == "" {
			add("%s: justification is required", where)
		}
		if strings.TrimSpace(e.Owner) == "" {
			add("%s: owner is required", where)
		}
		if e.Fingerprint == "" && e.RuleID == "" {
			add("%s: fingerprint or rule_id is required", where)
		}
		if e.Fingerprint != "" && !strings.HasPrefix(e.Fingerprint, "RGF-") && len(e.Fingerprint) < 12 {
			add("%s: fingerprint must be a finding id (RGF-...) or at least 12 characters of a fingerprint", where)
		}
		if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
			add("%s: expires is required, as YYYY-MM-DD", where)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w:\n  - %s", ErrInvalid, strings.Join(errs, "\n  - "))
	}
	return nil
}

func (c *Config) ToolTimeout(def time.Duration) time.Duration {
	if c.Tools.Timeout == "" {
		return def
	}
	d, _ := time.ParseDuration(c.Tools.Timeout)
	return d
}

func (c *Config) ToolDisabled(id string) bool {
	for _, t := range c.Tools.Disabled {
		if t == id {
			return true
		}
	}
	return false
}

const Template = `# ReleaseGuard configuration. Schema: schemas/releaseguard.schema.json
version: 1

project:
  name: %s

# quick | standard | comprehensive | production | high-assurance | custom
profile: standard

# Paths excluded from discovery and from findings (glob, ** supported).
exclude: []

audits:
  # Empty include means every applicable audit.
  include: []
  exclude: []
  # Audits that must execute in addition to the profile's mandatory set.
  mandatory: []

tools:
  disabled: []
  timeout: 10m

# Repository settings can only restrict network use, never widen it.
# "metadata" lets scanners download rules and vulnerability databases and send
# package coordinates (never source code) to public vulnerability services.
# network: off

# Run with --allow-exec to let ReleaseGuard execute this command.
# test_command: ["make", "test"]

reports:
  formats: [md, json, html]

# Accepted risks. Each needs a justification, an owner and an expiry date.
exceptions: []
`
