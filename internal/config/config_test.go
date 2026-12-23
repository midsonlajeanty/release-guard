package config

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestTemplateIsValid(t *testing.T) {
	cfg, err := Parse([]byte(fmt.Sprintf(Template, `"demo"`)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Profile != "standard" || cfg.Project.Name != "demo" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":        "version: 1\nprofil: standard\n",
		"wrong version":        "version: 2\n",
		"unknown profile":      "version: 1\nprofile: yolo\n",
		"unknown audit":        "version: 1\naudits:\n  include: [magic]\n",
		"unknown severity":     "version: 1\nthresholds:\n  max_open: {urgent: 1}\n",
		"negative threshold":   "version: 1\nthresholds:\n  max_open: {high: -1}\n",
		"network widening":     "version: 1\nnetwork: everything\n",
		"shell test command":   "version: 1\ntest_command: [\"make test && rm -rf /\"]\n",
		"exception no owner":   "version: 1\nexceptions:\n  - {id: E1, rule_id: x, justification: legacy}\n",
		"exception no reason":  "version: 1\nexceptions:\n  - {id: E1, rule_id: x, owner: team}\n",
		"exception bad expiry": "version: 1\nexceptions:\n  - {id: E1, rule_id: x, owner: t, justification: j, expires: tomorrow}\n",
		"bad timeout":          "version: 1\ntools:\n  timeout: forever\n",
		"short fingerprint":    "version: 1\nexceptions:\n  - {id: E1, fingerprint: a, owner: t, justification: j, expires: 2099-01-01}\n",
		"bad coverage":         "version: 1\nthresholds:\n  min_coverage: 2\n",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("expected rejection for %q", doc)
			}
		})
	}
}

func TestParseAcceptsExceptionAndHashesContent(t *testing.T) {
	doc := "version: 1\nexceptions:\n  - {id: E1, rule_id: rg.x, owner: platform, justification: false positive in generated code, expires: 2099-01-01}\n"
	a, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Parse([]byte(doc + "\n"))
	if a.Hash == "" || a.Hash == b.Hash {
		t.Fatal("hash must change with content")
	}
}

func TestLoadWithoutFileReturnsDefaults(t *testing.T) {
	cfg, err := Load(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != CurrentVersion || cfg.Path != "" {
		t.Fatalf("unexpected defaults %+v", cfg)
	}
}

func TestErrorListsEveryProblem(t *testing.T) {
	_, err := Parse([]byte("version: 1\nprofile: yolo\nnetwork: all\n"))
	if err == nil || !strings.Contains(err.Error(), "profile") || !strings.Contains(err.Error(), "network") {
		t.Fatalf("expected both problems reported, got %v", err)
	}
}

func TestSchemaMatchesConfigFields(t *testing.T) {
	data, err := os.ReadFile("../../schemas/releaseguard.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(Config{})
	fields := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		fields[tag] = true
		if _, ok := schema.Properties[tag]; !ok {
			t.Errorf("schema lacks %s", tag)
		}
	}
	for k := range schema.Properties {
		if !fields[k] {
			t.Errorf("schema declares unknown field %s", k)
		}
	}
}

func TestSemgrepRulesetsMustBeRegistryIDs(t *testing.T) {
	for _, bad := range []string{"https://evil.example/rules.yml", "/etc/rules.yml", "r/../x", "p/"} {
		if _, err := Parse([]byte("version: 1\ntools:\n  semgrep:\n    registry_rulesets: [\"" + bad + "\"]\n")); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if _, err := Parse([]byte("version: 1\ntools:\n  semgrep:\n    registry_rulesets: [p/golang, r/python.lang.security.audit]\n")); err != nil {
		t.Fatal(err)
	}
}
