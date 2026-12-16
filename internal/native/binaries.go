package native

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/model"
	"github.com/midsonlajeanty/release-guard/internal/tools"
)

type binaries struct{}

func (binaries) Definition() tools.Definition {
	return define("rg-binaries", "Release Guard committed executables", []string{"committed-binaries"}, tools.StatusTested,
		"Reads the first bytes of the files git tracks: programs, libraries, Java and WebAssembly classes. Build wrappers of Gradle and Maven, testdata and fixtures are left out. Needs git.")
}

func (binaries) Applicable(model.ProjectProfile) (bool, string) { return true, "" }

const maxNamedFiles = 10

func (binaries) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	files, err := tools.TrackedFiles(ctx, rc.Root)
	if err != nil {
		return tools.Output{Status: model.ExecNoInput, Reason: "cannot tell which files are committed: " + err.Error()}, nil
	}
	found := map[string][]string{}
	var dirs []string
	for _, rel := range files {
		if err := ctx.Err(); err != nil {
			return tools.Output{}, err
		}
		base := path.Base(rel)
		if base == "gradle-wrapper.jar" || base == "maven-wrapper.jar" || discovery.InTestData(rel) || discovery.Excluded(rel, rc.Exclude) {
			continue
		}
		if !isExecutable(filepath.Join(rc.Root, filepath.FromSlash(rel))) {
			continue
		}
		dir := path.Dir(rel)
		if len(found[dir]) == 0 {
			dirs = append(dirs, dir)
		}
		found[dir] = append(found[dir], base)
	}
	var out []tools.RawFinding
	for _, dir := range dirs {
		names := found[dir]
		list := strings.Join(names[:min(len(names), maxNamedFiles)], ", ")
		if len(names) > maxNamedFiles {
			list += fmt.Sprintf(" and %d more", len(names)-maxNamedFiles)
		}
		out = append(out, tools.RawFinding{
			RuleID: "rg.supply.committed-executable", Title: fmt.Sprintf("%d compiled file(s) committed in %s", len(names), displayPath(dir)),
			Description: "Nobody can review what a compiled file does, and no scanner of the source sees it: " + list + ".",
			Severity:    model.SeverityMedium, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: path.Join(dir, names[0]), ControlID: "RG-04.C8",
			// The names are part of the fingerprint: accepting some files must not accept one added later.
			Fingerprint:    "committed-executable:" + dir + ":" + strings.Join(names, ","),
			Recommendation: "Build it from source in the pipeline, or fetch a released version and verify its checksum.",
			References:     []model.Reference{{Standard: "OpenSSF Scorecard", ID: "Binary-Artifacts"}},
		})
	}
	return finish("rg-binaries", out, nil), nil
}

var executableMagics = [][]byte{
	[]byte("\x7fELF"), []byte("\x00asm"), []byte("!<arch>\n"),
	{0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe},
}

func isExecutable(p string) bool {
	// Lstat first: a tracked link can lead out of the project.
	if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(p) //nolint:gosec // a regular file tracked by the project
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 4096)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	if slices.ContainsFunc(executableMagics, func(magic []byte) bool { return bytes.HasPrefix(head, magic) }) {
		return true
	}
	if bytes.HasPrefix(head, []byte("PK\x03\x04")) {
		return slices.Contains([]string{".jar", ".war", ".ear", ".aar", ".whl", ".nupkg"}, strings.ToLower(filepath.Ext(p)))
	}
	// Windows programs start with "MZ", like some texts: offset 0x3c gives the place of the second signature.
	const pointer = 0x3c
	if len(head) < pointer+4 || !bytes.HasPrefix(head, []byte("MZ")) {
		return false
	}
	signature := uint64(binary.LittleEndian.Uint32(head[pointer:]))
	return signature+4 <= uint64(len(head)) && bytes.Equal(head[signature:signature+4], []byte("PE\x00\x00"))
}
