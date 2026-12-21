package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/catalog"
	"github.com/midsonlajeanty/releaseguard/internal/config"
	"github.com/midsonlajeanty/releaseguard/internal/discovery"
	"github.com/midsonlajeanty/releaseguard/internal/engine"
	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/policy"
	"github.com/midsonlajeanty/releaseguard/internal/remediation"
	"github.com/midsonlajeanty/releaseguard/internal/report"
	"github.com/midsonlajeanty/releaseguard/internal/toolman"
	"github.com/midsonlajeanty/releaseguard/internal/version"
)

var supportedVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const maxMessage = 8 << 20

type Options struct {
	Root    string
	Offline bool
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type server struct {
	opts Options
	out  io.Writer
	mu   sync.Mutex
}

func Serve(ctx context.Context, in io.Reader, out io.Writer, opts Options) error {
	s := &server{opts: opts, out: out}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), maxMessage)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			if err := s.send(response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}}); err != nil {
				return err
			}
			continue
		}
		if len(req.ID) == 0 {
			continue
		}
		result, rerr := s.handle(ctx, req)
		if err := s.send(response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr}); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return sc.Err()
}

func (s *server) send(r response) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = s.out.Write(append(data, '\n'))
	return err
}

func (s *server) handle(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := supportedVersions[0]
		for _, sv := range supportedVersions {
			if sv == p.ProtocolVersion {
				v = sv
			}
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "releaseguard", "version": version.Version},
			"instructions":    "ReleaseGuard audits the project at " + s.opts.Root + ". Run run_audit before reading reports. Never call a project secure or ready from code reading alone: rely on the run's decision, coverage and evidence, and say which controls were not executed.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolList()}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		text, err := s.call(ctx, p.Name, p.Arguments)
		if err != nil {
			return map[string]any{"content": []map[string]any{{"type": "text", "text": err.Error()}}, "isError": true}, nil
		}
		return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}, nil
	}
	return nil, &rpcError{-32601, "method not found: " + req.Method}
}

func schema(props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "additionalProperties": false}
}

var (
	runIDProp   = map[string]any{"type": "string", "description": "Run id; omit for the latest run"}
	auditsProp  = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Audit slugs, for example security or dependencies; omit for every applicable audit"}
	profileProp = map[string]any{"type": "string", "enum": policy.Names(), "description": "Policy profile"}
)

func toolList() []map[string]any {
	ro := map[string]any{"readOnlyHint": true, "openWorldHint": false}
	return []map[string]any{
		{"name": "discover_project", "description": "Detect languages, frameworks, infrastructure, CI and tests of the project.", "inputSchema": schema(map[string]any{}), "annotations": ro},
		{"name": "list_audits", "description": "List the audit catalog with controls, methods, tools and standards.", "inputSchema": schema(map[string]any{}), "annotations": ro},
		{"name": "plan_audit", "description": "Show which audits, controls and tools would run, and which are not applicable, skipped or missing.", "inputSchema": schema(map[string]any{"audits": auditsProp, "profile": profileProp}), "annotations": ro},
		{"name": "run_audit", "description": "Run passive audits (static analysis only: no project code execution, no active testing) and return the release decision summary.", "inputSchema": schema(map[string]any{"audits": auditsProp, "profile": profileProp}), "annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}},
		{"name": "get_report", "description": "Read a stored run as Markdown, JSON or SARIF.", "inputSchema": schema(map[string]any{"run_id": runIDProp, "format": map[string]any{"type": "string", "enum": []string{"md", "json", "sarif"}}}), "annotations": ro},
		{"name": "list_findings", "description": "List findings of a stored run, filtered by minimum severity and audit.", "inputSchema": schema(map[string]any{"run_id": runIDProp, "min_severity": map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}}, "audit": map[string]any{"type": "string"}}), "annotations": ro},
		{"name": "evaluate_gate", "description": "Evaluate the release decision of a stored run, optionally under another profile.", "inputSchema": schema(map[string]any{"run_id": runIDProp, "profile": profileProp}), "annotations": ro},
		{"name": "remediation_plan", "description": "Build a prioritized remediation plan from a stored run. It never changes code.", "inputSchema": schema(map[string]any{"run_id": runIDProp}), "annotations": ro},
		{"name": "record_review", "description": "Record an agent review of agent or manual controls (PASS, FAIL, WARNING, INCONCLUSIVE) and review findings. Tool-verified controls cannot be attested.", "inputSchema": schema(map[string]any{"review": map[string]any{"type": "object", "description": "Review document: reviewer, controls[{id,state,summary,evidence}], findings[{control_id,title,severity,confidence,path,line,description,recommendation}]"}}), "annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}},
	}
}

type args struct {
	Audits      []string        `json:"audits"`
	Profile     string          `json:"profile"`
	RunID       string          `json:"run_id"`
	Format      string          `json:"format"`
	MinSeverity string          `json:"min_severity"`
	Audit       string          `json:"audit"`
	Review      json.RawMessage `json:"review"`
}

func (s *server) call(ctx context.Context, name string, raw json.RawMessage) (string, error) {
	var a args
	if len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	if !engine.IsRunRef(a.RunID) {
		return "", errors.New("run_id must be latest or a run id")
	}
	store := engine.Store{Root: s.opts.Root}
	switch name {
	case "discover_project":
		cfg, err := config.Load(s.opts.Root, "")
		if err != nil {
			return "", err
		}
		p, err := discovery.Discover(s.opts.Root, discovery.Options{Exclude: cfg.Exclude})
		if err != nil {
			return "", err
		}
		return toJSON(p)
	case "list_audits":
		return toJSON(catalog.MustLoad())
	case "plan_audit":
		opts, err := s.engineOptions(a)
		if err != nil {
			return "", err
		}
		plan, err := engine.BuildPlan(ctx, opts)
		if err != nil {
			return "", err
		}
		return toJSON(plan)
	case "run_audit":
		opts, err := s.engineOptions(a)
		if err != nil {
			return "", err
		}
		runCtx, cancel := context.WithTimeout(ctx, time.Hour)
		defer cancel()
		plan, err := engine.BuildPlan(runCtx, opts)
		if err != nil {
			return "", err
		}
		run, err := engine.Execute(runCtx, plan)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		if err := report.Terminal(&b, run, false); err != nil {
			return "", err
		}
		return b.String(), nil
	case "get_report":
		run, err := store.Load(a.RunID)
		if err != nil {
			return "", err
		}
		format := a.Format
		if format == "" {
			format = "md"
		}
		var b strings.Builder
		if err := report.Write(&b, run, format, false); err != nil {
			return "", err
		}
		return b.String(), nil
	case "list_findings":
		run, err := store.Load(a.RunID)
		if err != nil {
			return "", err
		}
		min := model.SeverityInfo
		if a.MinSeverity != "" {
			sev, ok := model.ParseSeverity(a.MinSeverity)
			if !ok {
				return "", errors.New("unknown severity")
			}
			min = sev
		}
		var out []model.Finding
		for _, f := range run.Findings {
			if f.Severity.Rank() >= min.Rank() && (a.Audit == "" || f.Category == a.Audit || f.AuditID == a.Audit) {
				out = append(out, f)
			}
		}
		if out == nil {
			out = []model.Finding{}
		}
		return toJSON(out)
	case "evaluate_gate":
		run, err := store.Load(a.RunID)
		if err != nil {
			return "", err
		}
		if a.RunID == "" || a.RunID == "latest" {
			if err := engine.CheckCurrent(ctx, s.opts.Root, run); err != nil {
				return "", err
			}
		}
		if a.Profile != "" {
			cfg, err := config.Load(s.opts.Root, "")
			if err != nil {
				return "", err
			}
			eff, err := policy.Resolve(a.Profile, cfg)
			if err != nil {
				return "", err
			}
			policy.Reevaluate(run, eff, time.Now().UTC())
		}
		return toJSON(run.Gate)
	case "remediation_plan":
		run, err := store.Load(a.RunID)
		if err != nil {
			return "", err
		}
		var b strings.Builder
		if err := remediation.Markdown(&b, remediation.Build(run)); err != nil {
			return "", err
		}
		return b.String(), nil
	case "record_review":
		if len(a.Review) == 0 {
			return "", errors.New("review is required")
		}
		review, err := engine.ParseReview(a.Review)
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(review.Reviewer, "agent:") {
			return "", errors.New("record_review accepts agent reviews only (reviewer agent:<role>); human reviews go through releaseguard record")
		}
		rev := engine.Revision(ctx, s.opts.Root)
		if err := engine.RecordReview(s.opts.Root, review, rev); err != nil {
			return "", err
		}
		return fmt.Sprintf("recorded %d control attestation(s) and %d finding(s) for revision %s; run run_audit to include them", len(review.Controls), len(review.Findings), rev.String()), nil
	}
	return "", fmt.Errorf("unknown tool %q", name)
}

func (s *server) engineOptions(a args) (engine.Options, error) {
	user, err := config.LoadUser()
	if err != nil {
		return engine.Options{}, err
	}
	perms := model.Permissions{Network: model.NetworkMetadata}
	if user.Network == model.NetworkOff || s.opts.Offline {
		perms.Network = model.NetworkOff
	}
	bin, _ := toolman.BinDir()
	return engine.Options{Root: s.opts.Root, Profile: a.Profile, Selection: a.Audits, Permissions: perms, Concurrency: 4, ManagedDirs: []string{bin}}, nil
}

func toJSON(v any) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	return string(data), err
}
