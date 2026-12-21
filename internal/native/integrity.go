package native

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/midsonlajeanty/releaseguard/internal/model"
	"github.com/midsonlajeanty/releaseguard/internal/tools"
)

type integrity struct{}

func (integrity) Definition() tools.Definition {
	return define("rg-integrity", "ReleaseGuard integrity heuristics", []string{"stubs", "placeholders", "swallowed-errors", "assertion-free-tests", "fake-auth"}, tools.StatusTested,
		"Heuristic signals of incomplete or simulated implementations. Never asserts authorship.")
}

func (integrity) Applicable(p model.ProjectProfile) (bool, string) {
	if p.SourceFiles+p.TestFiles == 0 {
		return false, "no source or test files"
	}
	return true, ""
}

type linePattern struct {
	id, title, control, recommendation string
	severity                           model.Severity
	confidence                         model.Confidence
	re                                 *regexp.Regexp
	cwe                                string
	matchesStrings                     bool
}

var stubPatterns = []linePattern{
	{
		id: "rg.integrity.not-implemented", title: "Unimplemented code path", control: "RG-03.C1",
		severity: model.SeverityMedium, confidence: model.ConfidenceHigh,
		re:             regexp.MustCompile(`raise NotImplementedError|throw new Error\(\s*["'\x60](?i:not implemented|todo|unimplemented)|\bunimplemented!\(|\btodo!\(|panic\(\s*"(?i:not implemented|todo|unimplemented)|throw new (UnsupportedOperationException|NotImplementedException|NotImplementedError)\(|throw new \\?(LogicException|RuntimeException|Exception)\(\s*["'](?i:not implemented|todo)`),
		recommendation: "Implement the path or remove the entry point that reaches it, and cover it with a test.",
		cwe:            "CWE-1164",
	},
	{
		id: "rg.integrity.placeholder", title: "Placeholder content in production code", control: "RG-03.C4",
		severity: model.SeverityLow, confidence: model.ConfidenceMedium,
		re:             regexp.MustCompile(`(?i)lorem ipsum|["'](your[_-]?(api[_-]?key|secret|token|password)[_-]?here|changeme|replace[_-]?me|xxx+)["']`),
		recommendation: "Replace placeholder values with real data or configuration.",
		matchesStrings: true,
	},
	{
		id: "rg.integrity.hardcoded-credential-check", title: "Credential compared against a hard-coded literal", control: "RG-03.C4",
		severity: model.SeverityHigh, confidence: model.ConfidenceMedium,
		re:             regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|api_?key)\s*(===?|!==?)\s*["'][^"']{3,}["']`),
		recommendation: "Verify credentials against a hashed store or an identity provider, never against literals.",
		cwe:            "CWE-798",
	},
}

var markerPattern = regexp.MustCompile(`(?:^\s*(?://+|#+|/?\*+|--|;+)\s*(?:TODO|FIXME|XXX|HACK)\b)|\b(?:TODO|FIXME|XXX|HACK)\s*[:(]`)

var blockPatterns = []linePattern{
	{
		id: "rg.integrity.swallowed-exception", title: "Error silently swallowed", control: "RG-03.C2",
		severity: model.SeverityMedium, confidence: model.ConfidenceMedium,
		re:             regexp.MustCompile(`(?m)^[ \t]*except(?:\s+[\w.,() ]+(?:\s+as\s+\w+)?)?\s*:\s*\n[ \t]*(?:pass|\.\.\.)\s*$|catch\s*(?:\([^)]*\))?\s*\{\s*\}|if\s+err\s*!=\s*nil\s*\{\s*\}|\.catch\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}\s*\)`),
		recommendation: "Handle, log or propagate the error; a silent failure hides incidents.",
		cwe:            "CWE-390",
	},
	{
		id: "rg.integrity.auth-always-true", title: "Authorization or verification function always succeeds", control: "RG-03.C4",
		severity: model.SeverityHigh, confidence: model.ConfidenceMedium,
		re:             regexp.MustCompile(`(?mi)def\s+\w*(auth|verif|valid|permission|admin|login|allowed|can_)\w*\s*\([^)]*\)\s*(?:->\s*\w+\s*)?:\s*\n(?:[ \t]*(?:#.*|""".*""")?\n)*[ \t]*return\s+True\b|(?:function\s+|(?:const|let)\s+)\w*(auth|verif|valid|permission|admin|login|allowed|can)\w*\s*(?:=\s*(?:async\s*)?)?\([^)]*\)\s*(?::\s*\w+\s*)?(?:=>)?\s*\{\s*(?://.*\n\s*)*return\s+true;?\s*\}|func\s+\w*(?i:auth|verif|valid|permission|admin|login|allowed)\w*\([^)]*\)\s*bool\s*\{\s*(?://.*\n\s*)*return\s+true\s*\}`),
		recommendation: "Implement the check against real identity and permission data; add negative tests.",
		cwe:            "CWE-287",
	},
}

var (
	trivialAssertion = regexp.MustCompile(`assert\s+True\b|assert\s+1\s*==\s*1|expect\(\s*true\s*\)\.toBe\(\s*true\s*\)|expect\(\s*(\d+)\s*\)\.toBe\(\s*\d+\s*\)|assertTrue\(\s*true\s*\)|assert!\(\s*true\s*\)|\$this->assertTrue\(\s*true\s*\)`)
	assertionWords   = regexp.MustCompile(`(?i)\b(assert\w*|expect|should|require\.|t\.(error|errorf|fatal|fatalf|fail)|verify\(|toBe|toEqual|assertThat|check\.|must\.)`)
	pyEmptyTest      = regexp.MustCompile(`(?m)^[ \t]*def (test_\w+)\([^)]*\)\s*:\s*\n[ \t]*pass\s*$`)
)

func (integrity) Run(ctx context.Context, rc tools.RunContext) (tools.Output, error) {
	var out []tools.RawFinding
	source := rc.Profile.FilesOf("source")
	err := visit(ctx, rc.Root, source, func(rel string, lines []string, content []byte) {
		markers := 0
		firstMarker := 0
		for i, line := range lines {
			if markerInComment(line) {
				markers++
				if firstMarker == 0 {
					firstMarker = i + 1
				}
			}
			if isCodeComment(line) {
				continue
			}
			for _, p := range stubPatterns {
				if loc := p.re.FindStringIndex(line); loc != nil && (p.matchesStrings || !inStringLiteral(line, loc[0])) {
					out = append(out, heuristic(p, rel, i+1))
				}
			}
		}
		if markers > 0 {
			out = append(out, tools.RawFinding{
				RuleID: "rg.integrity.todo-markers", Title: fmt.Sprintf("%d TODO/FIXME marker(s) in production code", markers),
				Description: "Unresolved work markers often flag incomplete features.", Severity: model.SeverityInfo,
				Confidence: model.ConfidenceLow, Kind: model.KindHeuristic, Path: rel, Line: firstMarker, ControlID: "RG-03.C1",
				Recommendation: "Resolve the markers or track them in the issue tracker.", Fingerprint: "todo-markers:" + rel,
			})
		}
		for _, p := range blockPatterns {
			for _, loc := range p.re.FindAllIndex(content, -1) {
				out = append(out, heuristic(p, rel, lineAt(content, loc[0])))
			}
		}
	})
	if err != nil {
		return tools.Output{}, err
	}
	err = visit(ctx, rc.Root, rc.Profile.FilesOf("test"), func(rel string, lines []string, content []byte) {
		for i, line := range lines {
			if loc := trivialAssertion.FindStringIndex(line); loc != nil && !inStringLiteral(line, loc[0]) {
				out = append(out, tools.RawFinding{
					RuleID: "rg.integrity.trivial-assertion", Title: "Assertion that can never fail", Severity: model.SeverityMedium,
					Confidence: model.ConfidenceHigh, Kind: model.KindHeuristic, Path: rel, Line: i + 1, ControlID: "RG-03.C3", Related: []string{"RG-10.C2"},
					Recommendation: "Assert on the behaviour under test so the test fails when the behaviour breaks.",
				})
			}
		}
		for _, loc := range pyEmptyTest.FindAllIndex(content, -1) {
			out = append(out, tools.RawFinding{
				RuleID: "rg.integrity.empty-test", Title: "Test function with an empty body", Severity: model.SeverityMedium,
				Confidence: model.ConfidenceHigh, Kind: model.KindHeuristic, Path: rel, Line: lineAt(content, loc[0]), ControlID: "RG-03.C3", Related: []string{"RG-10.C2"},
				Recommendation: "Implement the test or delete it; an empty test reports success without checking anything.",
			})
		}
		if !assertionWords.Match(content) && len(content) > 0 && !goSetupOnly(rel, content) {
			out = append(out, tools.RawFinding{
				RuleID: "rg.integrity.no-assertions", Title: "Test file contains no assertion", Severity: model.SeverityMedium,
				Confidence: model.ConfidenceMedium, Kind: model.KindHeuristic, Path: rel, Line: 1, ControlID: "RG-10.C2", Related: []string{"RG-03.C3"},
				Recommendation: "Add assertions that verify outcomes, including failure cases.", Fingerprint: "no-assertions:" + rel,
			})
		}
	})
	if err != nil {
		return tools.Output{}, err
	}
	return finish("rg-integrity", out, nil), nil
}

func markerInComment(line string) bool {
	loc := markerPattern.FindStringIndex(line)
	if loc == nil {
		return false
	}
	before := line[:loc[0]]
	return strings.Contains(before, "#") || strings.Contains(before, "//") || strings.Contains(before, "/*") || strings.HasPrefix(strings.TrimSpace(before), "*") || strings.Contains(before, "--") || strings.Contains(before, "<!--")
}

func heuristic(p linePattern, rel string, line int) tools.RawFinding {
	f := tools.RawFinding{
		RuleID: p.id, Title: p.title, Severity: p.severity, Confidence: p.confidence, Kind: model.KindHeuristic,
		Path: rel, Line: line, ControlID: p.control, Recommendation: p.recommendation,
	}
	if p.cwe != "" {
		f.CWE = []string{p.cwe}
		f.References = []model.Reference{{Standard: "CWE", ID: p.cwe}}
	}
	return f
}

func inStringLiteral(line string, idx int) bool {
	var quote byte
	for i := 0; i < idx && i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == '\\' && quote != '`':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\'' || c == '`'):
			quote = c
		}
	}
	return quote != 0
}

var goTestFunc = regexp.MustCompile(`(?m)^func (Test|Benchmark|Fuzz|Example)\w*\(`)

// goSetupOnly is a Go test file with no test of its own, such as one holding only TestMain.
func goSetupOnly(rel string, content []byte) bool {
	if !strings.HasSuffix(rel, ".go") {
		return false
	}
	for _, m := range goTestFunc.FindAll(content, -1) {
		if string(m) != "func TestMain(" {
			return false
		}
	}
	return true
}
