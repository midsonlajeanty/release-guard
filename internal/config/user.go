package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"
)

type AuthorizedTarget struct {
	Host          string `yaml:"host"`
	Justification string `yaml:"justification"`
	Expires       string `yaml:"expires,omitempty"`
}

// UserSettings come only from the operator's own config directory. Content of
// the audited repository can never populate them.
type UserSettings struct {
	Version       int                `yaml:"version"`
	Network       string             `yaml:"network,omitempty"`
	ActiveTargets []AuthorizedTarget `yaml:"active_targets,omitempty"`
	Path          string             `yaml:"-"`
}

func UserDir() (string, error) {
	if d := os.Getenv("RELEASE_GUARD_HOME"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "release-guard"), nil
}

func LoadUser() (*UserSettings, error) {
	dir, err := UserDir()
	if err != nil {
		return &UserSettings{Version: 1}, nil
	}
	p := filepath.Join(dir, "settings.yaml")
	data, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return &UserSettings{Version: 1, Path: p}, nil
	}
	if err != nil {
		return nil, err
	}
	var s UserSettings
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	s.Path = p
	for i, t := range s.ActiveTargets {
		if t.Host == "" || t.Justification == "" {
			return nil, fmt.Errorf("%s: active_targets[%d] needs host and justification", p, i)
		}
		if t.Expires != "" {
			exp, err := time.Parse("2006-01-02", t.Expires)
			if err != nil {
				return nil, fmt.Errorf("%s: active_targets[%d].expires must be YYYY-MM-DD", p, i)
			}
			if time.Now().After(exp.Add(24 * time.Hour)) {
				s.ActiveTargets[i].Host = ""
			}
		}
	}
	return &s, nil
}

func (s *UserSettings) TargetAuthorized(host string) bool {
	for _, t := range s.ActiveTargets {
		if t.Host != "" && t.Host == host {
			return true
		}
	}
	return false
}
