package manifests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/version"
)

const root = "../.."

type manifest struct {
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Skills     string          `json:"skills"`
	Agents     string          `json:"agents"`
	Rules      string          `json:"rules"`
	MCPServers json.RawMessage `json:"mcpServers"`
	Icon       string          `json:"icon"`
	Logo       string          `json:"logo"`
	Interface  struct {
		Logo string `json:"logo"`
	} `json:"interface"`
}

func load(t *testing.T, rel string) manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return m
}

func mustExist(t *testing.T, owner, rel string) {
	t.Helper()
	if rel == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(rel, "./")))); err != nil {
		t.Errorf("%s references missing path %s", owner, rel)
	}
}

func TestPluginManifestsAgree(t *testing.T) {
	want := strings.TrimSuffix(version.Version, "-dev")
	for _, rel := range []string{"plugin.json", ".claude-plugin/plugin.json", ".codex-plugin/plugin.json", ".cursor-plugin/plugin.json", "gemini-extension.json"} {
		m := load(t, rel)
		if m.Name != "release-guard" {
			t.Errorf("%s: name %q", rel, m.Name)
		}
		if m.Version != want {
			t.Errorf("%s: version %q, binary is %q", rel, m.Version, want)
		}
		var mcpPath string
		_ = json.Unmarshal(m.MCPServers, &mcpPath)
		for _, p := range []string{m.Skills, m.Agents, m.Rules, mcpPath, m.Icon, m.Logo, m.Interface.Logo} {
			mustExist(t, rel, p)
		}
	}
}

func TestMCPConfigsStartTheServer(t *testing.T) {
	for _, rel := range []string{".mcp.json", "mcp.json"} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			MCPServers map[string]struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		s, ok := doc.MCPServers["release-guard"]
		if !ok || s.Command != "release-guard" || len(s.Args) != 1 || s.Args[0] != "mcp" {
			t.Errorf("%s must run `release-guard mcp`, got %+v", rel, s)
		}
	}
}

func TestMarketplacesPointAtRoot(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(root, ".agents/plugins/marketplace.json"))
	if err != nil {
		t.Fatal(err)
	}
	var codex struct {
		Plugins []struct {
			Name   string `json:"name"`
			Source struct {
				Source string `json:"source"`
				Path   string `json:"path"`
			} `json:"source"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(data, &codex); err != nil {
		t.Fatal(err)
	}
	if len(codex.Plugins) != 1 || codex.Plugins[0].Source.Path != "./" || codex.Plugins[0].Name != "release-guard" {
		t.Fatalf("unexpected Codex marketplace: %+v", codex)
	}
}

func TestSkillsAreDiscoverable(t *testing.T) {
	dirs, err := os.ReadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		data, err := os.ReadFile(filepath.Join(root, "skills", d.Name(), "SKILL.md"))
		if err != nil {
			t.Errorf("skills/%s has no SKILL.md", d.Name())
			continue
		}
		if !strings.HasPrefix(string(data), "---\nname: "+d.Name()+"\n") {
			t.Errorf("skills/%s/SKILL.md must start with name: %s", d.Name(), d.Name())
		}
	}
}
