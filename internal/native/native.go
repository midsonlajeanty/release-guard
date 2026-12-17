package native

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

const (
	maxScanBytes  = 1 << 20
	maxLineLength = 2000
)

func All() []tools.Adapter {
	return []tools.Adapter{integrity{}, supply{}, binaries{}, configCheck{}, docs{}, testInventory{}, observability{}, a11y{}, testRun{}, coverage{}}
}

func define(id, name string, caps []string, status tools.Status, notes string) tools.Definition {
	return tools.Definition{
		ID: id, Name: name, Kind: "native", License: "Apache-2.0", Capabilities: caps,
		Platforms: []string{"all"}, Network: "none", Risk: tools.RiskPassive, Timeout: 5 * time.Minute,
		Status: status, OutputFormat: "release-guard findings", OnError: "control marked ERROR", Notes: notes,
	}
}

func finish(id string, findings []tools.RawFinding, attest map[string]model.State) tools.Output {
	raw, _ := json.MarshalIndent(struct {
		Check    string                 `json:"check"`
		Findings []tools.RawFinding     `json:"findings"`
		Attest   map[string]model.State `json:"attest,omitempty"`
	}{id, findings, attest}, "", "  ")
	return tools.Output{Command: []string{"release-guard", "native", id}, Raw: raw, Findings: findings, Status: model.ExecOK, Attest: attest}
}

type fileVisitor func(rel string, lines []string, content []byte)

func visit(ctx context.Context, root string, rels []string, fn fileVisitor) error {
	for _, rel := range rels {
		if err := ctx.Err(); err != nil {
			return err
		}
		content := readText(filepath.Join(root, filepath.FromSlash(rel)))
		if content == nil {
			continue
		}
		fn(rel, splitLines(content), content)
	}
	return nil
}

func readText(p string) []byte {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxScanBytes {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	if bytes.IndexByte(b[:min(len(b), 8000)], 0) >= 0 {
		return nil
	}
	return b
}

func splitLines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), maxScanBytes)
	for sc.Scan() {
		line := sc.Text()
		if len(line) > maxLineLength {
			line = ""
		}
		out = append(out, line)
	}
	return out
}

func lineAt(content []byte, offset int) int {
	return bytes.Count(content[:offset], []byte("\n")) + 1
}

func ext(rel string) string { return strings.ToLower(filepath.Ext(rel)) }

func isCodeComment(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "--")
}

func exists(root string, names ...string) (string, bool) {
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(root, n)); err == nil {
			return n, true
		}
	}
	return "", false
}
