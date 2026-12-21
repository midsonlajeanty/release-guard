package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

const noCargoLock = "no Cargo.lock: commit it, ReleaseGuard does not create files in the project"

// cargoEnv also stops rustup from installing the toolchain a rust-toolchain.toml asks for.
func cargoEnv(rc RunContext) map[string]string {
	env := map[string]string{"CARGO_TARGET_DIR": filepath.Join(rc.TempDir, "target"), "RUSTUP_AUTO_INSTALL": "0", "CARGO_TERM_COLOR": "never"}
	if rc.Offline() {
		env["CARGO_NET_OFFLINE"] = "true"
	}
	for _, k := range []string{"CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"} {
		if v, ok := os.LookupEnv(k); ok {
			env[k] = v
		}
	}
	return env
}

func cargoWorkspaces(rc RunContext) []string {
	var dirs []string
	for _, c := range rc.Profile.Components {
		if c.Ecosystem != "cargo" || isIgnoredPath(c.Path) {
			continue
		}
		dir := filepath.Join(rc.Root, filepath.FromSlash(c.Path))
		if _, err := os.Stat(filepath.Join(dir, "Cargo.lock")); err == nil {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

func rustApplicable(p model.ProjectProfile) (bool, string) {
	for _, c := range p.Components {
		if c.Ecosystem == "cargo" {
			return true, ""
		}
	}
	return false, "no Cargo.toml"
}

func runCargo(ctx context.Context, rc RunContext, one func(context.Context, RunContext, string) (Output, error)) (Output, error) {
	if !rc.Permissions.ExecProject {
		return execRefused(), nil
	}
	dirs := cargoWorkspaces(rc)
	if len(dirs) == 0 {
		return Output{Status: model.ExecNoInput, Reason: noCargoLock}, nil
	}
	combined := Output{Status: model.ExecOK}
	for _, dir := range dirs {
		out, err := one(ctx, rc, dir)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		combined.Command = out.Command
		combined.Raw = append(append(combined.Raw, out.Raw...), '\n')
		combined.Findings = append(combined.Findings, out.Findings...)
		combined.Unanalyzed = append(combined.Unanalyzed, out.Unanalyzed...)
	}
	return combined, nil
}

type clippyAdapter struct{}

func (clippyAdapter) Definition() Definition {
	return Definition{
		ID: "clippy", Name: "Clippy", Kind: "external", Binary: "cargo-clippy", Homepage: "https://doc.rust-lang.org/clippy/",
		License: "MIT OR Apache-2.0", Capabilities: []string{"rust-lint"}, Platforms: allPlatforms,
		Install: []string{"rustup component add clippy"}, Network: "downloads the crates of Cargo.lock when network=metadata",
		Risk: RiskExecProject, Timeout: 20 * time.Minute, Status: StatusTested, OutputFormat: "json-lines", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it compiles the project, which runs build scripts and procedural macros. Needs a committed Cargo.lock; builds outside the project.",
	}
}

func (clippyAdapter) Applicable(p model.ProjectProfile) (bool, string) { return rustApplicable(p) }

func (clippyAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	return runCargo(ctx, rc, func(ctx context.Context, rc RunContext, dir string) (Output, error) {
		out, err := run(ctx, rc, dir, cargoEnv(rc), "clippy", "--locked", "--workspace", "--all-targets", "--keep-going", "--message-format=json", "--quiet",
			"--", "--cap-lints", "warn")
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		finished, err := parseClippy(rc.Root, dir, &out)
		if err != nil {
			return failed(out, "unparseable clippy output: "+err.Error())
		}
		if !finished || (out.ExitCode != 0 && len(out.Unanalyzed) == 0) {
			return failed(out, fmt.Sprintf("clippy exited with %d: %s", out.ExitCode, out.Reason))
		}
		return out, nil
	})
}

var clippyBugs = map[string]bool{
	"clippy::absurd_extreme_comparisons": true, "clippy::almost_swapped": true, "clippy::eq_op": true, "clippy::erasing_op": true,
	"clippy::ifs_same_cond": true, "clippy::infinite_iter": true, "clippy::invalid_regex": true, "clippy::never_loop": true,
	"clippy::out_of_bounds_indexing": true, "clippy::uninit_vec": true, "clippy::unit_cmp": true, "clippy::while_immutable_condition": true,
	"clippy::await_holding_lock": true, "unconditional_recursion": true,
}

func parseClippy(root, dir string, out *Output) (bool, error) {
	finished := false
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out.Raw))
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var msg struct {
			Reason  string `json:"reason"`
			Message struct {
				Level   string `json:"level"`
				Message string `json:"message"`
				Code    *struct {
					Code string `json:"code"`
				} `json:"code"`
				Spans []struct {
					File    string `json:"file_name"`
					Start   int    `json:"line_start"`
					End     int    `json:"line_end"`
					Column  int    `json:"column_start"`
					Primary bool   `json:"is_primary"`
				} `json:"spans"`
			} `json:"message"`
		}
		if err := json.Unmarshal(sc.Bytes(), &msg); err != nil {
			return false, err
		}
		finished = finished || msg.Reason == "build-finished"
		if msg.Reason != "compiler-message" {
			continue
		}
		for _, s := range msg.Message.Spans {
			if !s.Primary {
				continue
			}
			rel := Rel(root, filepath.Join(dir, filepath.FromSlash(s.File)))
			if msg.Message.Level == "error" {
				out.unanalyzed(rel, s.Start, "does not compile: "+msg.Message.Message)
				break
			}
			if msg.Message.Code == nil {
				break
			}
			code := msg.Message.Code.Code
			key := fmt.Sprintf("%s|%s|%d|%d", code, rel, s.Start, s.Column)
			if seen[key] {
				break
			}
			seen[key] = true
			sev := model.SeverityLow
			if clippyBugs[code] {
				sev = model.SeverityMedium
			}
			out.Findings = append(out.Findings, RawFinding{
				RuleID: "clippy." + strings.TrimPrefix(code, "clippy::"), Title: firstSentence(msg.Message.Message), Description: msg.Message.Message,
				Severity: sev, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
				Path: rel, Line: s.Start, EndLine: s.End, Column: s.Column, ControlID: "RG-02.C12", Recommendation: "Run cargo clippy for the suggested change.",
			})
			break
		}
	}
	return finished, sc.Err()
}

type cargoDenyAdapter struct{}

func (cargoDenyAdapter) Definition() Definition {
	return Definition{
		ID: "cargo-deny", Name: "cargo-deny", Kind: "external", Binary: "cargo-deny", Homepage: "https://embarkstudios.github.io/cargo-deny/",
		License: "MIT OR Apache-2.0", Capabilities: []string{"dependency-sources", "dependency-bans"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install cargo-deny", "cargo install --locked cargo-deny"}, Network: "downloads the crates of Cargo.lock when network=metadata",
		Risk: RiskExecProject, Timeout: 10 * time.Minute, Status: StatusTested, OutputFormat: "json-lines", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Requires --allow-exec: it calls cargo, and a .cargo/config.toml can name a program for cargo to run. Checks sources, wildcard versions and duplicates; vulnerabilities and licenses stay with OSV-Scanner.",
	}
}

func (cargoDenyAdapter) Applicable(p model.ProjectProfile) (bool, string) { return rustApplicable(p) }

const cargoDenyConfig = `[graph]
all-features = true
[bans]
multiple-versions = "warn"
wildcards = "deny"
allow-wildcard-paths = true
[sources]
unknown-registry = "deny"
unknown-git = "deny"
`

func (cargoDenyAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	return runCargo(ctx, rc, func(ctx context.Context, rc RunContext, dir string) (Output, error) {
		cfg := filepath.Join(rc.TempDir, "deny.toml")
		if err := os.WriteFile(cfg, []byte(cargoDenyConfig), 0o600); err != nil {
			return Output{}, err
		}
		args := []string{"--manifest-path", filepath.Join(dir, "Cargo.toml"), "--workspace", "--locked", "--config", cfg, "--format", "json", "--color", "never"}
		if rc.Offline() {
			args = append(args, "--offline")
		}
		out, err := run(ctx, rc, rc.TempDir, cargoEnv(rc), append(args, "check", "--hide-inclusion-graph", "bans", "sources")...)
		if err != nil || out.Status != model.ExecOK {
			return out, err
		}
		out.Raw = out.Stderr
		if err := parseCargoDeny(rc.Root, dir, &out); err != nil {
			return failed(out, fmt.Sprintf("cargo-deny exited with %d: %s", out.ExitCode, err))
		}
		return out, nil
	})
}

func parseCargoDeny(root, dir string, out *Output) error {
	manifestLines := fileLines{}
	manifest := path.Join(Rel(root, dir), "Cargo.toml")
	var duplicates []string
	summary := false
	sc := bufio.NewScanner(bytes.NewReader(out.Raw))
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		var d struct {
			Type   string `json:"type"`
			Fields struct {
				Level    string `json:"level"`
				Code     string `json:"code"`
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Labels   []struct {
					Span string `json:"span"`
				} `json:"labels"`
			} `json:"fields"`
		}
		if json.Unmarshal(sc.Bytes(), &d) != nil {
			continue
		}
		switch {
		case d.Type == "summary":
			summary = true
			continue
		case d.Type == "log" && strings.EqualFold(d.Fields.Level, "error"):
			return errors.New(firstLine(d.Fields.Message))
		case d.Type != "diagnostic":
			continue
		}
		span := ""
		if len(d.Fields.Labels) > 0 {
			span = d.Fields.Labels[0].Span
		}
		f := RawFinding{
			RuleID: "cargo-deny." + d.Fields.Code, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: manifest, ControlID: "RG-04.C7", Related: []string{"RG-04.C5"},
			Fingerprint: "cargo-deny:" + manifest + ":" + d.Fields.Code + ":" + span,
		}
		switch d.Fields.Code {
		case "source-not-allowed", "git-source-underspecified":
			f.Severity, f.Title = model.SeverityMedium, "Crate from an unreviewed source: "+span
			f.Description = d.Fields.Message + ". Code outside crates.io can change or disappear without a published version."
			f.Recommendation = "Use a published version, or pin the commit and record why the source is trusted."
			if repo := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(span, "git+"), "registry+"), "?", 2)[0]; repo != "" {
				f.Line = manifestLines.lineOf(root, manifest, repo)
			}
		case "wildcard":
			f.Severity, f.Title, f.Description = model.SeverityLow, "Wildcard dependency versions", d.Fields.Message
			f.Recommendation = "Give each dependency a version requirement."
		case "duplicate":
			names := strings.Fields(strings.ReplaceAll(span, "\n", " "))
			if len(names) > 0 {
				duplicates = append(duplicates, names[0])
			}
			continue
		default:
			if d.Fields.Severity != "error" {
				continue
			}
			f.Severity, f.Title, f.Description = model.SeverityLow, d.Fields.Message, d.Fields.Message
		}
		out.Findings = append(out.Findings, f)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if !summary {
		return errors.New("no summary in the output: " + out.Reason)
	}
	if len(duplicates) > 0 {
		sort.Strings(duplicates)
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "cargo-deny.duplicate", Title: fmt.Sprintf("%d crate(s) present in several versions", len(duplicates)), Description: "Crates: " + strings.Join(duplicates, ", ") + ".",
			Severity: model.SeverityInfo, Confidence: model.ConfidenceHigh, Kind: model.KindDetected, Path: manifest, ControlID: "RG-04.C7",
			Fingerprint: "cargo-deny:" + manifest + ":duplicate", Recommendation: "Align versions when upgrading.",
		})
	}
	return nil
}
