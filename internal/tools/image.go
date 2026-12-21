package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

// TraitImage is set by --image, never by the content of the project.
const TraitImage = "container-image"

const imageMaxIDs = 8

var imageName = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*(:[\w.-]+)?(@sha256:[a-f0-9]{64})?$`)

// CheckImage refuses what Trivy could read as an option or as a path.
func CheckImage(name string) error {
	if name != "" && (!imageName.MatchString(name) || strings.Contains(name, "..")) {
		return fmt.Errorf("--image wants the name of a local image such as shop:1.2, not %q", name)
	}
	return nil
}

type imageAdapter struct{}

func (imageAdapter) Definition() Definition {
	return Definition{
		ID: "trivy-image", Name: "Trivy (container image)", Kind: "external", Binary: "trivy", Homepage: "https://trivy.dev",
		License: "Apache-2.0", Capabilities: []string{"container-image-vulnerabilities"}, Platforms: allPlatforms,
		Install: []string{"releaseguard tools install trivy", "brew install trivy"}, Network: "downloads the vulnerability database of Trivy when network=metadata",
		Risk: RiskPassive, Timeout: 15 * time.Minute, Status: StatusTested, OutputFormat: "json", OnError: "control marked ERROR", VersionArgs: []string{"--version"},
		Notes: "Needs --image with an image built on this machine: it is read from the local Docker or Podman, never pulled from a registry. Checks the packages of the operating system of the image; the dependencies of the project come from OSV-Scanner. With --offline, the database Trivy downloaded before is used.",
	}
}

func (imageAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if !p.Has(TraitImage) {
		return false, "no --image"
	}
	return true, ""
}

type imageVulnerability struct {
	ID        string `json:"VulnerabilityID"`
	Package   string `json:"PkgName"`
	Installed string `json:"InstalledVersion"`
	Fixed     string `json:"FixedVersion"`
	Severity  string `json:"Severity"`
}

func (imageAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	name := rc.Options.Image
	if err := CheckImage(name); err != nil || name == "" {
		return Output{Status: model.ExecSkipped, Reason: "no valid --image"}, nil
	}
	args := []string{"image", "--image-src", "docker,podman", "--scanners", "vuln", "--pkg-types", "os", "--format", "json", "--quiet", "--skip-version-check", "--disable-telemetry"}
	if rc.Offline() {
		args = append(args, "--skip-db-update", "--offline-scan")
	}
	out, err := run(ctx, rc, rc.TempDir, nil, append(args, name)...)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	var doc struct {
		Metadata struct {
			OS *struct {
				Family string
				Name   string
				EOSL   bool
			}
		}
		Results []struct {
			Target          string
			Vulnerabilities []imageVulnerability
		}
	}
	if err := json.Unmarshal(out.Raw, &doc); err != nil || out.ExitCode != 0 {
		reason := lastText(string(out.Stderr))
		if strings.Contains(reason, "cannot be specified on the first run") {
			reason = "no vulnerability database yet: run once without --offline"
		}
		return failed(out, "trivy: "+reason)
	}
	location := "image " + name
	if os := doc.Metadata.OS; os == nil {
		out.unanalyzed(location, 0, "operating system not recognized: its packages were not checked")
	} else if os.EOSL {
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "trivy-image.end-of-life", Title: fmt.Sprintf("The image is based on %s %s, which no longer gets security fixes", os.Family, os.Name),
			Description: "New vulnerabilities of its packages will not be fixed.", Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: location, ControlID: "RG-04.C12", Fingerprint: "trivy-image:end-of-life:" + os.Family + os.Name, Recommendation: "Move the base image to a supported release.",
		})
	}
	type upgrade struct {
		pkg, installed string
		ids, fixed     []string
		severity       model.Severity
	}
	byPackage := map[string]*upgrade{}
	var order []string
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			key := v.Package + "@" + v.Installed
			u := byPackage[key]
			if u == nil {
				u = &upgrade{pkg: v.Package, installed: v.Installed, severity: model.SeverityInfo}
				byPackage[key], order = u, append(order, key)
			}
			if !slices.Contains(u.ids, v.ID) {
				u.ids = append(u.ids, v.ID)
			}
			if s := imageSeverity(v.Severity); s.Rank() > u.severity.Rank() {
				u.severity = s
			}
			for _, fixed := range strings.Split(v.Fixed, ",") {
				if fixed = strings.TrimSpace(fixed); fixed != "" && !slices.Contains(u.fixed, fixed) {
					u.fixed = append(u.fixed, fixed)
				}
			}
		}
	}
	for _, key := range order {
		u := byPackage[key]
		advice := "No fixed version yet: follow the advisories, or use another base image."
		if len(u.fixed) > 0 {
			slices.Sort(u.fixed)
			advice = "Rebuild the image on an updated base, or upgrade " + u.pkg + " to a version that has the fixes (" + strings.Join(u.fixed, ", ") + ")."
		}
		ids := u.ids
		if extra := len(ids) - imageMaxIDs; extra > 0 {
			ids = append(slices.Clone(ids[:imageMaxIDs]), fmt.Sprintf("and %d more", extra))
		}
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "trivy-image.vulnerable-package", Title: fmt.Sprintf("%s %s in the image has %d known vulnerabilities", u.pkg, u.installed, len(u.ids)),
			Description: strings.Join(ids, ", ") + ".", Severity: u.severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			Path: location, ControlID: "RG-04.C12", Fingerprint: "trivy-image:" + key, Recommendation: advice,
		})
	}
	out.Reason = fmt.Sprintf("%s: %d packages with known vulnerabilities", name, len(order))
	return out, nil
}

func imageSeverity(s string) model.Severity {
	switch s {
	case "CRITICAL":
		return model.SeverityCritical
	case "HIGH":
		return model.SeverityHigh
	case "MEDIUM":
		return model.SeverityMedium
	case "LOW":
		return model.SeverityLow
	}
	return model.SeverityInfo
}
