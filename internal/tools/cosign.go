package tools

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/model"
)

// TraitReleaseFiles is set by the command line of the user, never by the content of the project.
const TraitReleaseFiles = "release-files"

// ReleaseFiles names the files to publish and who must have signed them.
type ReleaseFiles struct {
	Dir, Signer, Issuer string
}

// Checked refuses settings that would accept any signer: anybody can get a valid Sigstore signature.
func (r ReleaseFiles) Checked() (ReleaseFiles, error) {
	if r.Dir == "" {
		if r.Signer != "" || r.Issuer != "" {
			return r, errors.New("--signer and --signer-issuer need --release-files with the folder to check")
		}
		return r, nil
	}
	if strings.Trim(r.Signer, "* ") == "" {
		return r, errors.New("--release-files needs --signer: anybody can sign a file, so say who must have signed it")
	}
	if r.Issuer == "" {
		switch {
		case strings.HasPrefix(r.Signer, "https://github.com/"):
			r.Issuer = "https://token.actions.githubusercontent.com"
		case strings.HasPrefix(r.Signer, "https://gitlab.com/"):
			r.Issuer = "https://gitlab.com"
		default:
			return r, errors.New("--signer needs --signer-issuer, for example https://accounts.google.com for a Google address")
		}
	}
	dir, err := filepath.Abs(r.Dir)
	if err != nil {
		return r, err
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return r, fmt.Errorf("--release-files: %s is not a folder", r.Dir)
	}
	r.Dir = dir
	return r, nil
}

type cosignAdapter struct{}

func (cosignAdapter) Definition() Definition {
	return Definition{
		ID: "cosign", Name: "Cosign", Kind: "external", Binary: "cosign", Homepage: "https://docs.sigstore.dev",
		License: "Apache-2.0", Capabilities: []string{"release-signatures"}, Platforms: allPlatforms,
		Install: []string{"release-guard tools install cosign"}, Network: "downloads the public keys of Sigstore when network=metadata",
		Risk: RiskPassive, Timeout: 5 * time.Minute, Status: StatusTested, OutputFormat: "text", OnError: "control marked ERROR", VersionArgs: []string{"version"},
		Notes: "Needs --release-files and --signer. Checks the *.sigstore.json signature next to each file of the folder, then the files listed in a signed SHA-256 list. Nothing is sent: only the keys of Sigstore are downloaded, and kept for --offline. Subfolders, PGP signatures, signatures made with a key, attestations and container images are not checked.",
	}
}

func (cosignAdapter) Applicable(p model.ProjectProfile) (bool, string) {
	if !p.Has(TraitReleaseFiles) {
		return false, "no --release-files"
	}
	return true, ""
}

const (
	bundleSuffix    = ".sigstore.json"
	maxChecksumList = 1 << 20
)

var (
	checksumLine   = regexp.MustCompile(`(?m)^([0-9a-fA-F]{64})[ \t]+\*?(\S.*?)\r?$`)
	notPublished   = []string{"artifacts.json", "metadata.json", "config.yaml"} // GoReleaser writes these for itself.
	proofSuffixes  = []string{bundleSuffix, ".sig", ".pem", ".asc", ".sha256", ".sha256sum", ".sha512", ".intoto.jsonl"}
	signerMismatch = "certificate identity"
)

type releaseFile struct {
	Name   string `json:"file"`
	SHA256 string `json:"sha256"`
	Result string `json:"result"`
}

func (a cosignAdapter) Run(ctx context.Context, rc RunContext) (Output, error) {
	dir := rc.Options.Release.Dir
	files, err := hashFiles(dir)
	if err != nil {
		return Output{}, err
	}
	keys, out, err := sigstoreKeys(ctx, rc)
	if err != nil || out.Status != model.ExecOK {
		return out, err
	}
	out = Output{Status: model.ExecOK}
	finding := func(rule, name, title, description, recommendation string, severity model.Severity) {
		out.Findings = append(out.Findings, RawFinding{
			RuleID: "cosign." + rule, Title: title, Description: description, Severity: severity, Confidence: model.ConfidenceHigh, Kind: model.KindDetected,
			ControlID: "RG-04.C10", Fingerprint: "cosign:" + rule + ":" + name, Recommendation: recommendation,
		})
	}
	results := map[string]string{}
	for _, bundle := range slices.Sorted(maps.Keys(files)) {
		if files[bundle] == "" {
			out.unanalyzed(bundle, 0, "a link, not a file: not checked")
			continue
		}
		if !strings.HasSuffix(bundle, bundleSuffix) {
			continue
		}
		name, problem := signedFile(dir, bundle, files)
		if problem != "" {
			out.unanalyzed(bundle, 0, problem)
			continue
		}
		check, err := a.verify(ctx, rc, keys, filepath.Join(dir, name), filepath.Join(dir, bundle))
		if err != nil || check.Status != model.ExecOK {
			return check, err
		}
		out.Command = check.Command
		message := cosignError(string(check.Stderr))
		switch {
		case check.ExitCode == 0:
			if results[name] != "changed" {
				results[name] = "signed"
			}
			for _, m := range listedChecksums(filepath.Join(dir, name)) {
				listed := path.Base(m[2])
				switch sum := files[listed]; {
				case sum == "":
				case strings.EqualFold(sum, m[1]):
					results[listed] = cmp.Or(results[listed], "listed in "+name)
				default:
					results[listed] = "changed"
					finding("changed-file", listed, "Release file "+listed+" differs from its signed checksum", "The signed list "+name+" gives another SHA-256 for this file.", "Do not publish it. Build and sign the release again.", model.SeverityHigh)
				}
			}
		case strings.Contains(message, "trusted root") || strings.Contains(message, "trusted material"):
			return failed(check, message)
		case strings.Contains(message, signerMismatch):
			results[name] = "wrong signer"
			finding("wrong-signer", name, "Release file "+name+" is not signed by the expected signer", message+".", "Do not publish it before you know who signed it, or correct --signer.", model.SeverityHigh)
		default:
			results[name] = "invalid signature"
			finding("invalid-signature", name, "Signature of release file "+name+" is not valid", message+".", "Do not publish it. Build and sign the release again.", model.SeverityHigh)
		}
	}
	var unsigned []string
	var report []releaseFile
	checked := 0
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if slices.ContainsFunc(proofSuffixes, func(s string) bool { return strings.HasSuffix(name, s) }) || slices.Contains(notPublished, name) {
			continue
		}
		if results[name] == "" {
			results[name] = "no signature"
			unsigned = append(unsigned, name)
		}
		if results[name] == "signed" || strings.HasPrefix(results[name], "listed in ") {
			checked++
		}
		report = append(report, releaseFile{name, files[name], results[name]})
	}
	if len(report) == 0 {
		return Output{Status: model.ExecNoInput, Reason: "no file to publish in " + dir}, nil
	}
	if len(unsigned) > 0 {
		finding("no-signature", "", fmt.Sprintf("%d release file(s) without a Sigstore signature", len(unsigned)), "Files: "+strings.Join(unsigned[:min(len(unsigned), maxListedNames)], ", ")+".",
			"Sign each file, or sign one list of SHA-256 checksums that names them all.", model.SeverityLow)
	}
	out.Raw, err = json.MarshalIndent(report, "", "  ")
	out.Reason = fmt.Sprintf("%d of %d release files signed by %s", checked, len(report), rc.Options.Release.Signer)
	return out, err
}

func cosignError(stderr string) string {
	for line := range strings.Lines(stderr) {
		if message, ok := strings.CutPrefix(line, "Error: "); ok {
			return firstLine(message)
		}
	}
	return firstLine(stderr)
}

func (cosignAdapter) verify(ctx context.Context, rc RunContext, keys, file, bundle string) (Output, error) {
	r := rc.Options.Release
	signer := []string{"--certificate-identity", r.Signer}
	if strings.Contains(r.Signer, "*") {
		signer = []string{"--certificate-identity-regexp", "^" + strings.ReplaceAll(regexp.QuoteMeta(r.Signer), `\*`, ".*") + "$"}
	}
	return run(ctx, rc, rc.TempDir, nil, append([]string{"verify-blob", "--bundle", bundle, "--trusted-root", keys, "--certificate-oidc-issuer", r.Issuer}, append(signer, file)...)...)
}

// sigstoreKeys returns the file of public keys that signatures are checked against. With it, Cosign needs no network.
func sigstoreKeys(ctx context.Context, rc RunContext) (string, Output, error) {
	cache := cacheDir("sigstore")
	if cache == "" {
		cache = rc.TempDir
	}
	out := Output{Status: model.ExecOK}
	if !rc.Offline() {
		if err := os.MkdirAll(cache, 0o700); err != nil {
			return "", out, err
		}
		var err error
		if out, err = run(ctx, rc, rc.TempDir, map[string]string{"TUF_ROOT": cache}, "initialize"); err != nil || out.Status != model.ExecOK {
			return "", out, err
		}
	}
	found, _ := filepath.Glob(filepath.Join(cache, "*", "targets", "trusted_root.json"))
	if len(found) == 0 {
		out.Status, out.Reason = model.ExecFailed, "the public keys of Sigstore are not available: run once with network access"
		return "", out, nil
	}
	return found[0], out, nil
}

// hashFiles reads the top level of the folder. A link gets no hash: it can lead anywhere.
func hashFiles(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !e.Type().IsRegular() {
			files[e.Name()] = ""
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name())) //nolint:gosec // a folder the user named
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		files[e.Name()] = hex.EncodeToString(h.Sum(nil))
	}
	return files, nil
}

// signedFile finds the file of a signature by its name, or by the digest in the signature when the names differ.
func signedFile(dir, bundle string, files map[string]string) (name, problem string) {
	var doc struct {
		Envelope  json.RawMessage `json:"dsseEnvelope"`
		Signature struct {
			Digest struct {
				Value string `json:"digest"`
			} `json:"messageDigest"`
		} `json:"messageSignature"`
	}
	data, err := os.ReadFile(filepath.Join(dir, bundle)) //nolint:gosec // a folder the user named
	if err == nil {
		err = json.Unmarshal(data, &doc)
	}
	if err == nil && doc.Envelope != nil {
		return "", "it is an attestation, not a signature: not checked"
	}
	name = strings.TrimSuffix(bundle, bundleSuffix)
	if files[name] != "" {
		return name, ""
	}
	if digest, decodeErr := base64.StdEncoding.DecodeString(doc.Signature.Digest.Value); err == nil && decodeErr == nil {
		for _, other := range slices.Sorted(maps.Keys(files)) {
			if files[other] == hex.EncodeToString(digest) {
				return other, ""
			}
		}
	}
	return "", "the file it signs is not in the folder"
}

func listedChecksums(file string) [][]string {
	f, err := os.Open(file) //nolint:gosec // a folder the user named
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxChecksumList+1))
	if err != nil || len(data) > maxChecksumList || bytes.IndexByte(data, 0) >= 0 {
		return nil
	}
	var out [][]string
	for _, m := range checksumLine.FindAllSubmatch(data, -1) {
		out = append(out, []string{string(m[0]), string(m[1]), string(m[2])})
	}
	return out
}
