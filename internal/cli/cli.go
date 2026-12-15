package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/midsonlajeanty/release-guard/internal/config"
	"github.com/midsonlajeanty/release-guard/internal/engine"
	"github.com/midsonlajeanty/release-guard/internal/policy"
)

const (
	ExitOK           = 0
	ExitBlocked      = 1
	ExitUsage        = 2
	ExitConfig       = 3
	ExitInconclusive = 4
	ExitConditions   = 5
	ExitInternal     = 10
	ExitInterrupted  = 130
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}

func usageErr(format string, a ...any) error {
	return &exitError{code: ExitUsage, err: fmt.Errorf(format, a...)}
}

func exitWith(code int) error { return &exitError{code: code} }

type App struct {
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
	Env    func(string) string
}

type globals struct {
	dir     string
	config  string
	noColor bool
	quiet   bool
	verbose bool
	ci      bool
	offline bool
}

type command struct {
	name    string
	summary string
	usage   string
	run     func(ctx context.Context, a *App, g *globals, args []string) error
}

func (a *App) commands() []command {
	return []command{
		{"init", "Create release-guard.yaml for the project", "init [--profile name] [--force]", cmdInit},
		{"doctor", "Check the environment, configuration and tools", "doctor [--format terminal|json]", cmdDoctor},
		{"discover", "Detect languages, frameworks, infrastructure and tests", "discover [--format terminal|json]", cmdDiscover},
		{"plan", "Show which audits, controls and tools would run", "plan [audit...] [--profile name] [--format terminal|json]", cmdPlan},
		{"audit", "Run the applicable audits and produce evidence", "audit [audit...|--all] [flags]", cmdAudit},
		{"report", "Render a stored run in another format", "report [--run id] --format md|json|html|sarif|junit [--output file]", cmdReport},
		{"findings", "List findings of a stored run", "findings [--run id] [--severity min] [--audit slug] [--status s] [--new] [--format terminal|json]", cmdFindings},
		{"score", "Show scores and coverage of a stored run", "score [--run id] [--format terminal|json]", cmdScore},
		{"gate", "Evaluate the release decision for a stored run", "gate [--run id] [--profile name] [--strict] [--format terminal|json]", cmdGate},
		{"fix-plan", "Build a prioritized remediation plan", "fix-plan [--run id] [--format md|json] [--output file]", cmdFixPlan},
		{"verify", "Re-run audits and confirm which findings are resolved", "verify [--run id] [flags]", cmdVerify},
		{"record", "Record an agent or human review of controls", "record <review.json|->", cmdRecord},
		{"tools", "List, install, update or remove scanners", "tools list|install|update|update-db|uninstall [tool...]", cmdTools},
		{"policy", "List, show or validate policies", "policy list|show <profile>|validate", cmdPolicy},
		{"catalog", "Print the audit catalog", "catalog [--format md|json]", cmdCatalog},
		{"sbom", "Generate a software bill of materials", "sbom [--format cyclonedx|spdx] [--output file]", cmdSBOM},
		{"mcp", "Serve Release Guard over the Model Context Protocol (stdio)", "mcp", cmdMCP},
		{"version", "Print the version", "version [--format terminal|json]", cmdVersion},
	}
}

func (a *App) Run(ctx context.Context, args []string) int {
	err := a.dispatch(ctx, args)
	if err == nil {
		return ExitOK
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.err != nil {
			fmt.Fprintln(a.Stderr, "release-guard:", ee.err)
			if ee.code == ExitUsage {
				fmt.Fprintln(a.Stderr, "Run 'release-guard help' for usage.")
			}
		}
		return ee.code
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(a.Stderr, "release-guard: interrupted")
		return ExitInterrupted
	}
	if errors.Is(err, config.ErrInvalid) {
		fmt.Fprintln(a.Stderr, "release-guard:", err)
		return ExitConfig
	}
	if errors.Is(err, engine.ErrNoRun) || errors.Is(err, policy.ErrUnknownProfile) {
		fmt.Fprintln(a.Stderr, "release-guard:", err)
		return ExitUsage
	}
	fmt.Fprintln(a.Stderr, "release-guard:", err)
	return ExitInternal
}

func (a *App) dispatch(ctx context.Context, args []string) error {
	g := &globals{dir: "."}
	rest, err := parseGlobals(g, args)
	if err != nil {
		return err
	}
	if a.Env != nil && (a.Env("NO_COLOR") != "" || a.Env("CI") != "") {
		g.noColor = true
	}
	if a.Env != nil && a.Env("CI") != "" {
		g.ci = true
	}
	if len(rest) == 0 || rest[0] == "help" || rest[0] == "-h" || rest[0] == "--help" {
		if len(rest) > 1 {
			return a.helpFor(rest[1])
		}
		a.help()
		return nil
	}
	if rest[0] == "--version" {
		return cmdVersion(ctx, a, g, nil)
	}
	for _, c := range a.commands() {
		if c.name == rest[0] {
			return c.run(ctx, a, g, rest[1:])
		}
	}
	return usageErr("unknown command %q", rest[0])
}

func parseGlobals(g *globals, args []string) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			rest = append(rest, arg)
			continue
		}
		takeValue := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i+1 >= len(args) {
				return "", usageErr("flag %s needs a value", arg)
			}
			i++
			return args[i], nil
		}
		switch name {
		case "C", "dir":
			v, err := takeValue()
			if err != nil {
				return nil, err
			}
			g.dir = v
		case "config":
			v, err := takeValue()
			if err != nil {
				return nil, err
			}
			g.config = v
		case "no-color":
			g.noColor = true
		case "q", "quiet":
			g.quiet = true
		case "v", "verbose":
			g.verbose = true
		case "ci":
			g.ci, g.noColor = true, true
		case "offline":
			g.offline = true
		default:
			rest = append(rest, arg)
		}
	}
	return rest, nil
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, flag.ErrHelp
			}
			return nil, usageErr("%s: %v", fs.Name(), err)
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func (a *App) help() {
	fmt.Fprintf(a.Stdout, `Release Guard: evidence-driven release readiness for any stack.

Usage:
  release-guard [global flags] <command> [flags]

Commands:
`)
	cmds := a.commands()
	for _, c := range cmds {
		fmt.Fprintf(a.Stdout, "  %-10s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(a.Stdout, `
Global flags:
  -C, --dir path    Project directory (default: current directory)
  --config file     Configuration file (default: release-guard.yaml)
  --offline         Forbid any network access by scanners
  --ci              Non-interactive, no color
  --no-color        Disable colors
  -q, --quiet       Print only results
  -v, --verbose     Print tool progress

Audits: %s

Exit codes:
  0  success, READY (or READY_WITH_CONDITIONS without --strict)
  1  BLOCKED, or verify found unresolved findings
  2  usage error
  3  configuration error
  4  INCONCLUSIVE
  5  READY_WITH_CONDITIONS with --strict
  10 internal error
  130 interrupted

Run 'release-guard help <command>' for command flags.
`, strings.Join(auditSlugs(), ", "))
}

func (a *App) helpFor(name string) error {
	for _, c := range a.commands() {
		if c.name == name {
			fmt.Fprintf(a.Stdout, "%s\n\nUsage:\n  release-guard %s\n", c.summary, c.usage)
			if fs := flagsFor(name); fs != nil {
				fmt.Fprintln(a.Stdout, "\nFlags:")
				fs.SetOutput(a.Stdout)
				fs.PrintDefaults()
			}
			return nil
		}
	}
	return usageErr("unknown command %q", name)
}

func flagsFor(name string) *flag.FlagSet {
	switch name {
	case "audit":
		fs := newFlags(name)
		(&auditFlags{}).bind(fs)
		return fs
	case "verify":
		fs := newFlags(name)
		(&auditFlags{}).bind(fs)
		fs.String("run", "latest", "baseline run to verify against")
		return fs
	}
	return nil
}

func auditSlugs() []string {
	var out []string
	for _, a := range mustCatalog().Audits {
		out = append(out, a.Slug)
	}
	sort.Strings(out)
	return out
}

func color(g *globals, w io.Writer) bool {
	if g.noColor {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
