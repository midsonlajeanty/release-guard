package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/policy"
	"github.com/midsonlajeanty/releaseguard/internal/redact"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
	"github.com/midsonlajeanty/releaseguard/internal/version"
)

const defaultToolTimeout = 10 * time.Minute

type toolResult struct {
	tool PlannedTool
	out  tools.Output
	exec model.ToolExecution
	ev   *model.Evidence
}

func Execute(ctx context.Context, p *Plan) (*model.AuditRun, error) {
	started := time.Now().UTC()
	runID := started.Format("20060102T150405Z") + "-" + randomHex(3)
	store := Store{Root: p.Root}
	runDir, err := store.CreateRun(runID)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "releaseguard-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	run := &model.AuditRun{
		SchemaVersion: model.SchemaVersion, RunID: runID, GuardVersion: version.Version, StartedAt: started,
		Root: p.Root, Revision: p.Revision, Profile: p.Policy.Name, ConfigHash: p.Config.Hash,
		Selection: p.Selection, Permissions: p.Permissions, Project: p.Project,
		Suppressions: suppressionFiles(p.Root),
	}
	results := p.runTools(ctx, tmp, runDir, run)
	if ctx.Err() != nil {
		run.Partial = true
	}
	for _, r := range results {
		run.Executions = append(run.Executions, r.exec)
		if r.ev != nil {
			run.Evidence = append(run.Evidence, *r.ev)
		}
	}
	findings := normalize(p, results)
	reviews, err := LoadReviews(p.Root)
	if err != nil {
		return nil, err
	}
	run.IgnoredReviews = reviews.trusted(ctx, p.Root, p.Revision)
	attest := map[string]attestation{}
	reviewed, err := reviews.apply(p, attest)
	if err != nil {
		return nil, err
	}
	findings = append(findings, reviewed...)
	findings = dedupe(findings)
	reviews.applyTriage(p.Revision, findings)
	run.AcceptedRisks = applyExceptions(findings, p.Config.Exceptions, started)
	if p.opts.Baseline != "" {
		base, err := store.Load(p.opts.Baseline)
		if err != nil {
			return nil, fmt.Errorf("baseline: %w", err)
		}
		markNew(findings, base)
		run.BaselineRunID = base.RunID
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].Location.Path != findings[j].Location.Path {
			return findings[i].Location.Path < findings[j].Location.Path
		}
		return findings[i].Location.StartLine < findings[j].Location.StartLine
	})
	run.Findings = findings
	run.Audits = auditResults(p, results, findings, attest)
	run.Score = computeScore(run.Audits, run.Executions, findings)
	run.FinishedAt = time.Now().UTC()
	run.Gate = policy.Evaluate(run, p.Policy, run.FinishedAt)
	if err := store.Save(run); err != nil {
		return nil, err
	}
	return run, nil
}

func (p *Plan) runTools(ctx context.Context, tmp, runDir string, run *model.AuditRun) []toolResult {
	var queue []PlannedTool
	var results []toolResult
	for _, t := range p.Tools {
		if t.Run {
			queue = append(queue, t)
			continue
		}
		results = append(results, toolResult{tool: t, exec: model.ToolExecution{Tool: t.ID, Status: model.ExecMissing, Reason: t.Reason, AuditIDs: auditIDs(t.Controls)}})
	}
	workers := p.opts.Concurrency
	if workers <= 0 {
		workers = 4
	}
	jobs := make(chan PlannedTool)
	out := make(chan toolResult)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				out <- p.runOne(ctx, t, tmp, runDir, run)
			}
		}()
	}
	go func() {
		for _, t := range queue {
			if ctx.Err() != nil {
				out <- toolResult{tool: t, exec: model.ToolExecution{Tool: t.ID, Version: t.Version, Status: model.ExecCanceled, Reason: "canceled before start", AuditIDs: auditIDs(t.Controls)}}
				continue
			}
			jobs <- t
		}
		close(jobs)
		wg.Wait()
		close(out)
	}()
	var retry []toolResult
	for r := range out {
		if r.exec.Status == model.ExecFailed && usesNetwork(r.tool, p.Permissions) {
			retry = append(retry, r)
			continue
		}
		results = append(results, r)
	}
	for _, r := range retry {
		if ctx.Err() == nil {
			again := p.runOne(ctx, r.tool, tmp, runDir, run)
			again.exec.Retried = true
			if again.exec.Status != model.ExecOK {
				again.exec.Reason = "failed twice, second attempt alone: " + again.exec.Reason
			}
			r = again
		}
		results = append(results, r)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].tool.ID < results[j].tool.ID })
	return results
}

func (p *Plan) runOne(ctx context.Context, t PlannedTool, tmp, runDir string, run *model.AuditRun) toolResult {
	p.emit(Event{Kind: "start", Tool: t.ID})
	timeout := t.Definition.Timeout
	if timeout == 0 {
		timeout = defaultToolTimeout
	}
	timeout = p.Config.ToolTimeout(timeout)
	if p.opts.Timeout > 0 {
		timeout = p.opts.Timeout
	}
	toolTmp := filepath.Join(tmp, t.ID)
	_ = os.MkdirAll(toolTmp, 0o700)
	rc := tools.RunContext{
		Root: p.Root, Profile: p.Project, Binary: t.Path, Version: t.Version, Permissions: p.Permissions,
		Timeout: timeout, Exclude: p.Config.Exclude, TempDir: toolTmp,
		Options: tools.Options{
			SemgrepRulesets: p.Config.Tools.Semgrep.RegistryRulesets, GitleaksHistory: p.Config.Tools.Gitleaks.History, Release: p.opts.Release, GitHubRepo: p.opts.GitHubRepo, Coverage: p.opts.Coverage, Image: p.opts.Image,
			TestCommand: p.Config.TestCommand, Targets: p.Permissions.ActiveTargets,
		},
	}
	start := time.Now()
	out, err := safeRun(ctx, t.adapter, rc)
	exec := model.ToolExecution{Tool: t.ID, Version: t.Version, Status: out.Status, Reason: out.Reason, ExitCode: out.ExitCode,
		DurationMS: time.Since(start).Milliseconds(), Findings: len(out.Findings), AuditIDs: auditIDs(t.Controls)}
	exec.Unanalyzed = p.unanalyzed(out.Unanalyzed)
	if err != nil {
		exec.Status, exec.Reason = model.ExecFailed, err.Error()
		out.Findings = nil
	}
	if exec.Status == "" {
		exec.Status = model.ExecOK
	}
	exec.Reason = redact.String(exec.Reason)
	res := toolResult{tool: t, out: out, exec: exec}
	if len(out.Raw) > 0 || len(out.Stderr) > 0 {
		ev, err := writeEvidence(runDir, run, t, out)
		if err == nil {
			res.ev = &ev
			res.exec.EvidenceID = ev.ID
		}
	}
	p.emit(Event{Kind: "done", Tool: t.ID, Message: fmt.Sprintf("%s (%d findings, %s)", res.exec.Status, len(out.Findings), time.Since(start).Round(time.Millisecond))})
	return res
}

func (p *Plan) unanalyzed(issues []model.FileIssue) []model.FileIssue {
	seen := map[string]bool{}
	var out []model.FileIssue
	for _, i := range issues {
		i.Path = filepath.ToSlash(i.Path)
		if seen[i.Path] || discovery.Excluded(i.Path, p.Config.Exclude) || discovery.InIgnoredDir(i.Path) {
			continue
		}
		seen[i.Path] = true
		i.Reason = truncate(redact.String(i.Reason), 200)
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out
}

func safeRun(ctx context.Context, a tools.Adapter, rc tools.RunContext) (out tools.Output, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("adapter panic: %v", r)
		}
	}()
	return a.Run(ctx, rc)
}

func writeEvidence(runDir string, run *model.AuditRun, t PlannedTool, out tools.Output) (model.Evidence, error) {
	data, redacted := redact.Bytes(out.Raw)
	sum := sha256.Sum256(data)
	id := "EV-" + t.ID
	name := t.ID + ".out"
	if err := os.WriteFile(filepath.Join(runDir, "evidence", name), data, 0o600); err != nil {
		return model.Evidence{}, err
	}
	if len(out.Stderr) > 0 {
		errData, _ := redact.Bytes(out.Stderr)
		_ = os.WriteFile(filepath.Join(runDir, "evidence", t.ID+".err"), errData, 0o600)
	}
	return model.Evidence{
		ID: id, Kind: "tool-output", AuditIDs: auditIDs(t.Controls), Tool: t.ID, ToolVersion: t.Version,
		Command: redactArgs(out.Command), ExitCode: out.ExitCode, Path: "evidence/" + name, SHA256: hex.EncodeToString(sum[:]),
		Bytes: len(data), Redacted: redacted, Revision: run.Revision.String(), ConfigHash: run.ConfigHash, CreatedAt: time.Now().UTC(),
	}, nil
}

func redactArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = redact.String(a)
	}
	return out
}

func auditIDs(controls []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range controls {
		if len(c) >= 5 && !seen[c[:5]] {
			seen[c[:5]] = true
			out = append(out, c[:5])
		}
	}
	sort.Strings(out)
	return out
}

func (p *Plan) emit(e Event) {
	if p.opts.Progress != nil {
		p.opts.Progress(e)
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "000000"
	}
	return hex.EncodeToString(b)
}

var ErrNoRun = errors.New("no audit run found; run `releaseguard audit` first")

var suppressionNames = []string{
	".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".trivyignore", ".trivyignore.yaml",
	".hadolint.yaml", ".hadolint.yml", "zizmor.yml", ".github/zizmor.yml", "osv-scanner.toml", ".shellcheckrc", ".bandit",
	"knip.json", "knip.jsonc", ".knip.json", ".knip.jsonc", "knip.ts", "knip.js", "knip.config.ts", "knip.config.js",
}

func suppressionFiles(root string) []string {
	var out []string
	for _, n := range suppressionNames {
		if fi, err := os.Lstat(filepath.Join(root, n)); err == nil && fi.Mode().IsRegular() {
			out = append(out, n)
		}
	}
	return out
}

// usesNetwork limits automatic retries to tools that reach the network, where
// transient DNS or rate-limit failures are common under parallel load. Active tools
// never run twice: the number of requests was announced to the user.
func usesNetwork(t PlannedTool, perms model.Permissions) bool {
	if perms.Network != model.NetworkMetadata || t.Definition.Risk == tools.RiskActive {
		return false
	}
	n := strings.ToLower(t.Definition.Network)
	return n != "" && !strings.HasPrefix(n, "none")
}
