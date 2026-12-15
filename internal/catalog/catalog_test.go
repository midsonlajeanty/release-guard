package catalog

import (
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

func TestCatalogHasTwentyMandatoryAudits(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Audits) != 20 {
		t.Fatalf("expected 20 audits, got %d", len(c.Audits))
	}
	weights := 0.0
	for _, d := range c.Domains {
		weights += d.Weight
	}
	if weights != 100 {
		t.Fatalf("domain weights sum to %v", weights)
	}
	for _, a := range c.Audits {
		if a.Description == "" || a.Success == "" || a.Failure == "" || a.Remediation == "" || len(a.Controls) == 0 {
			t.Errorf("%s is incomplete", a.ID)
		}
		for _, ctl := range a.Controls {
			if ctl.Title == "" {
				t.Errorf("%s has an empty title", ctl.ID)
			}
		}
	}
}

func TestLookupBySlugOrID(t *testing.T) {
	c := MustLoad()
	for _, k := range []string{"security", "RG-05", "rg-05"} {
		if a, ok := c.Audit(k); !ok || a.ID != "RG-05" {
			t.Fatalf("lookup %q failed", k)
		}
	}
	if _, ok := c.Audit("nope"); ok {
		t.Fatal("unexpected match")
	}
}

func TestApplies(t *testing.T) {
	p := model.ProjectProfile{Traits: []string{"backend"}, Languages: []model.LanguageStat{{Name: "Go", Files: 3}}}
	if ok, _ := Applies(nil, p); !ok {
		t.Fatal("empty conditions must apply")
	}
	if ok, _ := Applies([]string{"web-ui", "backend"}, p); !ok {
		t.Fatal("any-of semantics expected")
	}
	if ok, _ := Applies([]string{"lang:Go"}, p); !ok {
		t.Fatal("language condition expected to match")
	}
	if ok, why := Applies([]string{"web-ui"}, p); ok || why == "" {
		t.Fatal("expected non-applicable with reason")
	}
}
