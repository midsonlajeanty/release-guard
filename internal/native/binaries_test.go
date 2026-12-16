package native

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

func TestCommittedExecutables(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	const elf = "\x7fELF\x02\x01"
	program := "MZ" + strings.Repeat("\x00", 0x3a) + "\x40\x00\x00\x00PE\x00\x00"
	root, prof := project(t, map[string]string{
		"tools/helper": elf, "tools/setup.exe": program, "libs/a.jar": "PK\x03\x04", "web/m.wasm": "\x00asm\x01",
		"notes.txt": "MZ is a prefix" + strings.Repeat(" ", 80), "sheet.xlsx": "PK\x03\x04", "gradle/wrapper/gradle-wrapper.jar": "PK\x03\x04",
		"testdata/sample": elf, "build-output": elf, ".gitignore": "build-output\n",
	})
	if err := os.Symlink("/bin/sh", filepath.Join(root, "link")); err != nil {
		t.Skip("symlinks unsupported")
	}
	run := func() tools.Output {
		out, err := binaries{}.Run(context.Background(), tools.RunContext{Root: root, Profile: prof})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := run(); out.Status != model.ExecNoInput {
		t.Fatalf("without a repository: status %s %+v", out.Status, out.Findings)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
		if msg, err := exec.Command(git, append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, msg)
		}
	}
	marker := filepath.Join(t.TempDir(), "ran")
	if msg, err := exec.Command(git, "-C", root, "config", "core.fsmonitor", "touch "+marker).CombinedOutput(); err != nil {
		t.Fatalf("git config: %s", msg)
	}
	var got []string
	for _, f := range run().Findings {
		got = append(got, f.Path+" "+strings.Fields(f.Title)[0])
	}
	if all := strings.Join(got, ","); all != "libs/a.jar 1,tools/helper 2,web/m.wasm 1" {
		t.Errorf("found %s", all)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the git configuration of the project started a program")
	}
}

func TestDependencyUpdateTool(t *testing.T) {
	manifest := map[string]string{"package.json": `{"name":"a","dependencies":{"b":"1.0.0"}}`}
	root, prof := project(t, manifest)
	if len(runAll(t, root, prof)["rg.supply.no-update-tool"]) != 1 {
		t.Error("missing update tool not reported")
	}
	for name, content := range map[string]string{".github/dependabot.yml": "version: 2\n", ".github/renovate.json5": "{}", "package.json": `{"name":"a","dependencies":{"b":"1.0.0"},"renovate":{}}`} {
		root, prof := project(t, map[string]string{"package.json": manifest["package.json"], name: content})
		if len(runAll(t, root, prof)["rg.supply.no-update-tool"]) != 0 {
			t.Errorf("%s not recognized", name)
		}
	}
}
