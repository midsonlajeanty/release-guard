package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

// TraitGitHubRepo is set by the command line of the user, never by the content of the project.
const TraitGitHubRepo = "github-repo"

// TraitGitHubPublic marks a --github-repo audit that also judges open-source collaboration rules.
const TraitGitHubPublic = "github-public"

// TraitCoverage is set by --coverage, never by a report found in the project.
const TraitCoverage = "coverage-report"

const (
	scorecardToken     = "GITHUB_AUTH_TOKEN" //nolint:gosec // the name of a variable
	scorecardBest      = 10
	scorecardWeak      = 5
	scorecardNoResult  = -1
	scorecardMaxDetail = 8
)

var (
	gitHubRepo        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	scorecardControls = map[string]string{"Branch-Protection": "RG-16.C8", "Code-Review": "RG-16.C8", "Signed-Releases": "RG-04.C11"}
)

// CheckGitHubRepo refuses what could be read as an option or as another host.
func CheckGitHubRepo(repo string, offline bool) error {
	switch {
	case repo == "":
		return nil
	case !gitHubRepo.MatchString(repo):
		return fmt.Errorf("--github-repo wants OWNER/NAME, not %q", repo)
	case offline:
		return errors.New("--github-repo asks GitHub: it cannot be used with --offline")
	case os.Getenv(scorecardToken) == "":
		return errors.New("--github-repo needs a read-only GitHub token in " + scorecardToken + "; other token variables are ignored on purpose")
	}
	return nil
}

type scorecardAdapter struct{}

func (scorecardAdapter) Definition() Definition {
	return Definition{
		ID: "scorecard", Name: "OpenSSF Scorecard", Kind: "external", Binary: "scorecard", Homepage: "https://scorecard.dev",
		License: "Apache-2.0", Capabilities: []string{"repository-settings"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install scorecard"}, Network: "asks the GitHub API about the repository named by --github-repo",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusImplemented, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Needs --github-repo OWNER/NAME and a read-only token in GITHUB_AUTH_TOKEN, which is only given to Scorecard. Runs the three checks that the files of the project cannot answer: branch protection, code review and signed releases; with --private, signed releases only. Reads what is on GitHub, not the local copy. Nothing of the project is sent except its name.",
	}
}

func (scorecardAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if !p.Has(TraitGitHubRepo) {
		return false, "no --github-repo"
	}
	return true, ""
}

func (scorecardAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	repo := rc.Options.GitHubRepo
	if err := CheckGitHubRepo(repo, rc.Offline()); err != nil {
		return Output{Status: model.ExecSkipped, Reason: err.Error()}, nil
	}
	requested := []string{"Branch-Protection", "Code-Review", "Signed-Releases"}
	if rc.Profile.Has(model.TraitPrivate) {
		requested = []string{"Signed-Releases"}
	}
	checks := "--checks=" + strings.Join(requested, ",")
	out, err := run(ctx, rc, rc.TempDir, map[string]string{scorecardToken: os.Getenv(scorecardToken)},
		"--repo=github.com/"+repo, checks, "--format=json", "--show-details")
	if err != nil {
		return out, err
	}
	if out.Status == model.ExecTimeout {
		out.Reason += ": " + lastText(string(out.Stderr))
		return out, nil
	}
	if out.Status != model.ExecOK {
		return out, nil
	}
	var doc struct {
		Checks []struct {
			Name          string   `json:"name"`
			Score         int      `json:"score"`
			Reason        string   `json:"reason"`
			Details       []string `json:"details"`
			Documentation struct {
				URL string `json:"url"`
			} `json:"documentation"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || len(doc.Checks) == 0 {
		return failed(out, fmt.Sprintf("scorecard exited with %d: %s", out.ExitCode, lastText(string(out.Stderr))))
	}
	out.Reason = ""
	answered := 0
	seen := map[string]bool{}
	for _, c := range doc.Checks {
		control, asked := scorecardControls[c.Name]
		if !asked {
			continue
		}
		seen[c.Name] = true
		if c.Score == scorecardNoResult {
			out.unanalyzed("github.com/"+repo, 0, c.Name+": "+c.Reason)
			continue
		}
		answered++
		if c.Score >= scorecardBest {
			continue
		}
		var missing []string
		for _, d := range c.Details {
			if text, ok := strings.CutPrefix(d, "Warn: "); ok {
				missing = append(missing, text)
			}
		}
		if extra := len(missing) - scorecardMaxDetail; extra > 0 {
			missing = append(missing[:scorecardMaxDetail], fmt.Sprintf("and %d more", extra))
		}
		severity := model.SeverityLow
		if c.Score < scorecardWeak {
			severity = model.SeverityMedium
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "scorecard." + c.Name, Title: fmt.Sprintf("%s on GitHub: %d out of %d", strings.ReplaceAll(c.Name, "-", " "), c.Score, scorecardBest),
			Description: strings.Join(append([]string{c.Reason}, missing...), "; ") + ".", Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: "github.com/" + repo, ControlID: control, Fingerprint: "scorecard:" + c.Name, Recommendation: "See " + c.Documentation.URL,
		})
	}
	for _, name := range requested {
		if !seen[name] {
			out.unanalyzed("github.com/"+repo, 0, name+": no answer")
		}
	}
	return out.unlessAllFailed(answered > 0), nil
}
