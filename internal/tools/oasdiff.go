package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/midsonlajeanty/release-guard/internal/execx"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

type oasdiffAdapter struct{}

func (oasdiffAdapter) Definition() Definition {
	return Definition{
		ID: "oasdiff", Name: "oasdiff", Kind: "external", Binary: "oasdiff", Homepage: "https://www.oasdiff.com",
		License: "Apache-2.0", Capabilities: []string{"api-breaking-changes"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install oasdiff", "brew install oasdiff"}, Network: "none (remote references are not followed)",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Compares each OpenAPI 3 document with the same path in the last release: the closest earlier git tag that holds a version number, pre-releases left out. Needs the tags and history of the repository. A document that was added, moved or deleted since that tag is not compared.",
	}
}

func (oasdiffAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	return has(p, "openapi", "no OpenAPI document")
}

const (
	oasdiffError   = 3
	oasdiffBadSpec = 102
	maxSpecFiles   = 500
	maxSpecBytes   = 32 << 20
	remoteStub     = "release-guard-remote-reference.yaml"
)

type oasdiffChange struct {
	ID        string          `json:"id"`
	Text      string          `json:"text"`
	Level     int             `json:"level"`
	Operation string          `json:"operation"`
	Path      string          `json:"path"`
	Base      oasdiffLocation `json:"baseSource"`
	Revision  oasdiffLocation `json:"revisionSource"`
}

type oasdiffLocation struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

func (oasdiffAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	git, ok := execx.LookPath("git")
	if !ok {
		return Output{Status: model.ExecNoInput, Reason: "git is needed to read the last release"}, nil
	}
	tag := lastRelease(ctx, git, rc.Root)
	if tag == "" {
		return Output{Status: model.ExecNoInput, Reason: "no earlier release tag to compare with (a shallow clone has none)"}, nil
	}
	released := func(rel string) ([]byte, error) {
		return gitOutput(ctx, git, rc.Root, "cat-file", "blob", tag+":./"+rel)
	}
	combined := Output{Status: model.ExecOK}
	compared := 0
	for i, spec := range groupFiles(rc.Profile, "openapi") {
		if _, err := released(spec); err != nil {
			continue
		}
		compared++
		dir := filepath.Join(rc.TempDir, fmt.Sprintf("oasdiff-%d", i))
		remote, err := CopySpec(rc.Root, spec, filepath.Join(dir, "current"))
		if err != nil {
			combined.unanalyzed(spec, 0, err.Error())
			continue
		}
		if _, err := copySpec(released, spec, filepath.Join(dir, "released")); err != nil {
			combined.unanalyzed(spec, 0, "version in "+tag+": "+err.Error())
			continue
		}
		out, err := run(ctx, rc, dir, nil, "breaking", "--format", "json", "released/"+spec, "current/"+spec)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		combined.Command = out.Command
		if out.ExitCode == oasdiffBadSpec {
			combined.unanalyzed(spec, 0, firstLine(string(out.Stderr)))
			continue
		}
		var changes []oasdiffChange
		if err := json.Unmarshal(out.Raw, &changes); err != nil || out.ExitCode != 0 {
			return failed(out, fmt.Sprintf("oasdiff exited with %d on %s: %s", out.ExitCode, spec, firstLine(string(out.Stderr))))
		}
		if remote > 0 {
			combined.unanalyzed(spec, 0, fmt.Sprintf("%d remote references not compared", remote))
		}
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		// oasdiff repeats a change in a shared schema for every operation that uses it.
		type origin struct {
			id             string
			base, revision oasdiffLocation
		}
		var order []origin
		groups := map[origin][]oasdiffChange{}
		for _, c := range changes {
			o := origin{c.ID, c.Base, c.Revision}
			if len(groups[o]) == 0 {
				order = append(order, o)
			}
			groups[o] = append(groups[o], c)
		}
		for _, o := range order {
			combined.Findings = append(combined.Findings, breakingChange(groups[o], spec, tag))
		}
	}
	if compared == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no OpenAPI document of this project exists at the same path in " + tag}, nil
	}
	return combined, nil
}

func breakingChange(changes []oasdiffChange, spec, tag string) RawFinding {
	var texts []string
	for _, c := range changes {
		texts = append(texts, strings.TrimPrefix(strings.TrimSpace(c.Operation+" "+c.Path)+": "+strings.ReplaceAll(c.Text, "`", ""), ": "))
	}
	c, title, listed := changes[0], "Breaking API change: "+texts[0], texts
	if len(texts) > 1 {
		title += fmt.Sprintf(" (%d places)", len(texts))
	}
	if len(listed) > maxListedNames {
		listed = append(listed[:maxListedNames:maxListedNames], fmt.Sprintf("and %d more", len(texts)-maxListedNames))
	}
	f := RawFinding{
		RuleID: "oasdiff." + c.ID, Title: title, Description: "Since " + tag + ": " + strings.Join(listed, "; ") + ".",
		Severity: model.SeverityLow, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: spec, ControlID: "RG-07.C6",
		Fingerprint:    "oasdiff:" + c.ID + ":" + spec + ":" + texts[0],
		Recommendation: "Keep the old behavior, or release a new major version and tell the clients. Record an intended break under exceptions.",
	}
	if c.Level >= oasdiffError {
		f.Severity = model.SeverityMedium
	}
	if rel, ok := strings.CutPrefix(filepath.ToSlash(c.Revision.File), "current/"); ok {
		f.Path, f.Line, f.Column = rel, c.Revision.Line, c.Revision.Column
	}
	return f
}

// lastRelease starts before HEAD when HEAD itself is tagged, so a release is compared with the one before it.
func lastRelease(ctx context.Context, git, root string) string {
	describe := []string{"describe", "--tags", "--abbrev=0", "--match", "*[0-9]*.[0-9]*", "--exclude", "*-rc*", "--exclude", "*-beta*", "--exclude", "*-alpha*"}
	from := "HEAD"
	if _, err := gitOutput(ctx, git, root, append(describe, "--exact-match", from)...); err == nil {
		from = "HEAD^"
	}
	out, err := gitOutput(ctx, git, root, append(describe, from)...)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// gitOutput is for commands that read objects only: describe and cat-file run no hook, filter or textconv program of the repository.
func gitOutput(ctx context.Context, git, root string, args ...string) ([]byte, error) {
	res, err := execx.Run(ctx, execx.Command{Path: git, Args: append([]string{"-C", root}, args...), Timeout: time.Minute, MaxOutput: maxSpecBytes})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 || res.TimedOut || res.Canceled || res.Truncated {
		return nil, fmt.Errorf("git %s failed", args[0])
	}
	return res.Stdout, nil
}

// TrackedFiles lists the regular files git tracks below root. fsmonitor is off because the configuration of a repository can make it a program.
func TrackedFiles(ctx context.Context, root string) ([]string, error) {
	git, ok := execx.LookPath("git")
	if !ok {
		return nil, errors.New("git is not installed")
	}
	raw, err := gitOutput(ctx, git, root, "-c", "core.fsmonitor=false", "ls-files", "--stage", "-z")
	if err != nil {
		return nil, errors.New("not a git repository, or git cannot read it")
	}
	var files []string
	for _, entry := range strings.Split(string(raw), "\x00") {
		if meta, rel, ok := strings.Cut(entry, "\t"); ok && strings.HasPrefix(meta, "100") {
			files = append(files, rel)
		}
	}
	return files, nil
}

// CopySpec copies a document of the project for a tool that would otherwise download its remote references, and counts those references.
func CopySpec(root, spec, dst string) (int, error) {
	return copySpec(projectFile(root), spec, dst)
}

// projectFile reads through os.Root so that a referenced file that is a link cannot leave the project.
func projectFile(root string) func(rel string) ([]byte, error) {
	return func(rel string) ([]byte, error) {
		r, err := os.OpenRoot(root)
		if err != nil {
			return nil, err
		}
		defer func() { _ = r.Close() }()
		return r.ReadFile(filepath.FromSlash(rel))
	}
}

// copySpec copies a document and the local files it refers to. oasdiff downloads http references, so each one is pointed at an empty local file, and counted.
func copySpec(read func(rel string) ([]byte, error), spec, dst string) (int, error) {
	queue, seen, remote := []string{spec}, map[string]bool{spec: true}, map[string]bool{}
	stub := map[string]any{}
	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		data, err := read(rel)
		if err != nil {
			return 0, errors.New("cannot read " + rel)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return 0, errors.New("invalid YAML or JSON in " + rel)
		}
		if rel == spec && len(doc.Content) > 0 && mapValue(doc.Content[0], "openapi") == nil {
			return 0, errors.New("not an OpenAPI 3 document")
		}
		var refs []string
		collectRefs(&doc, &refs)
		replaced := false
		for _, ref := range refs {
			if base, fragment, _ := strings.Cut(ref, "#"); isRemote(ref) && base != "" {
				data = bytes.ReplaceAll(data, []byte(base), []byte(strings.Repeat("../", strings.Count(rel, "/"))+remoteStub))
				addPointer(stub, fragment)
				remote[ref], replaced = true, true
			}
		}
		if replaced {
			// An escaped URL survives the replacement above, so the result is read again.
			doc, refs = yaml.Node{}, nil
			if err := yaml.Unmarshal(data, &doc); err != nil {
				return 0, errors.New("invalid YAML or JSON in " + rel)
			}
			collectRefs(&doc, &refs)
		}
		for _, ref := range refs {
			u, err := url.Parse(ref)
			if err != nil || isRemote(ref) {
				return 0, errors.New("remote reference not followed in " + rel)
			}
			if u.Path == "" {
				continue
			}
			next := path.Join(path.Dir(rel), u.Path)
			if path.IsAbs(u.Path) || strings.Contains(u.Path, "\\") || !filepath.IsLocal(filepath.FromSlash(next)) {
				return 0, errors.New("reference outside the project in " + rel)
			}
			if !seen[next] && next != remoteStub {
				seen[next] = true
				queue = append(queue, next)
			}
		}
		if len(seen) > maxSpecFiles {
			return 0, errors.New("too many referenced files")
		}
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return 0, err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil { //nolint:gosec // rel was checked to be local
			return 0, err
		}
	}
	if len(remote) == 0 {
		return 0, nil
	}
	data, err := yaml.Marshal(stub)
	if err != nil {
		return 0, err
	}
	return len(remote), os.WriteFile(filepath.Join(dst, remoteStub), data, 0o600)
}

func isRemote(ref string) bool {
	u, err := url.Parse(ref)
	return err != nil || u.Scheme != "" || u.Host != ""
}

func addPointer(doc map[string]any, pointer string) {
	for _, token := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		if token == "" {
			return
		}
		if plain, err := url.PathUnescape(token); err == nil {
			token = plain
		}
		token = strings.NewReplacer("~1", "/", "~0", "~").Replace(token)
		child, ok := doc[token].(map[string]any)
		if !ok {
			child = map[string]any{}
			doc[token] = child
		}
		doc = child
	}
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	for i := 0; n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func collectRefs(n *yaml.Node, refs *[]string) {
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			key, value := resolveAlias(c), resolveAlias(n.Content[i+1])
			if key.Value == "$ref" && value.Kind == yaml.ScalarNode {
				*refs = append(*refs, value.Value)
			}
		}
		collectRefs(c, refs)
	}
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}
