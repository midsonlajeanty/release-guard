package toolman

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxDownload = 400 << 20

var allowedHosts = map[string]bool{"github.com": true, "objects.githubusercontent.com": true, "release-assets.githubusercontent.com": true}

var ErrChecksum = errors.New("checksum mismatch")

func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

func baseDir() (string, error) {
	if d := os.Getenv("RELEASE_GUARD_TOOLS_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "release-guard", "tools"), nil
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		d, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(d, "release-guard", "tools"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "release-guard", "tools"), nil
}

func BinDir() (string, error) {
	d, err := baseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "bin"), nil
}

type Installed struct {
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	SHA256      string    `json:"sha256"`
	Source      string    `json:"source"`
	InstalledAt time.Time `json:"installed_at"`
}

type Manager struct {
	Client *http.Client
	Dir    string
}

func New() (*Manager, error) {
	d, err := baseDir()
	if err != nil {
		return nil, err
	}
	return &Manager{Dir: d, Client: &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			return checkURL(req.URL)
		},
	}}, nil
}

func checkURL(u *url.URL) error {
	if u.Scheme != "https" || !allowedHosts[u.Hostname()] {
		return fmt.Errorf("refusing download from %s", u.Redacted())
	}
	return nil
}

func (m *Manager) manifestPath() string { return filepath.Join(m.Dir, "installed.json") }

func (m *Manager) List() (map[string]Installed, error) {
	data, err := os.ReadFile(m.manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Installed{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]Installed{}
	return out, json.Unmarshal(data, &out)
}

func (m *Manager) save(all map[string]Installed) error {
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.manifestPath(), data, 0o600)
}

func (m *Manager) Install(ctx context.Context, tool string) (Installed, error) {
	rel, ok := Find(tool)
	if !ok {
		return Installed{}, fmt.Errorf("%s has no verified release in the catalog; install it with your package manager", tool)
	}
	asset, ok := rel.Assets[Platform()]
	if !ok {
		return Installed{}, fmt.Errorf("%s %s has no verified build for %s", tool, rel.Version, Platform())
	}
	u, err := url.Parse(asset.URL)
	if err != nil {
		return Installed{}, err
	}
	if err := checkURL(u); err != nil {
		return Installed{}, err
	}
	data, err := m.download(ctx, asset.URL)
	if err != nil {
		return Installed{}, err
	}
	if err := verify(data, asset); err != nil {
		return Installed{}, err
	}
	cache := filepath.Join(m.Dir, "cache", tool, rel.Version)
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return Installed{}, err
	}
	if err := os.WriteFile(filepath.Join(cache, filepath.Base(u.Path)), data, 0o600); err != nil {
		return Installed{}, err
	}
	binary, err := Extract(data, asset)
	if err != nil {
		return Installed{}, err
	}
	bin := filepath.Join(m.Dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil { //nolint:gosec // directory of executables on PATH
		return Installed{}, err
	}
	name := tool
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	tmp, err := os.CreateTemp(bin, "."+tool+"-*")
	if err != nil {
		return Installed{}, err
	}
	_, werr := tmp.Write(binary)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
		return Installed{}, werr
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil { //nolint:gosec // installed binary must be executable
		_ = os.Remove(tmp.Name())
		return Installed{}, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(bin, name)); err != nil {
		_ = os.Remove(tmp.Name())
		return Installed{}, err
	}
	all, err := m.List()
	if err != nil {
		return Installed{}, err
	}
	inst := Installed{Tool: tool, Version: rel.Version, SHA256: asset.SHA256, Source: asset.URL, InstalledAt: time.Now().UTC()}
	all[tool] = inst
	return inst, m.save(all)
}

func verify(data []byte, a Asset) error {
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != a.SHA256 {
		return fmt.Errorf("%w for %s: expected %s, got %s", ErrChecksum, a.URL, a.SHA256, got)
	}
	return nil
}

func (m *Manager) Uninstall(tool string) error {
	all, err := m.List()
	if err != nil {
		return err
	}
	if _, ok := all[tool]; !ok {
		return fmt.Errorf("%s is not managed by Release Guard", tool)
	}
	name := tool
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if err := os.Remove(filepath.Join(m.Dir, "bin", name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.RemoveAll(filepath.Join(m.Dir, "cache", tool))
	delete(all, tool)
	return m.save(all)
}

func (m *Manager) download(ctx context.Context, src string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "release-guard-toolman")
	resp, err := m.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", src, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDownload {
		return nil, fmt.Errorf("download %s exceeds %d bytes", src, maxDownload)
	}
	return data, nil
}

// Extract returns only the declared archive member, so crafted entry names
// can never write outside the tools directory.
func Extract(data []byte, a Asset) ([]byte, error) {
	switch a.Archive {
	case "raw":
		return data, nil
	case "tar.gz":
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			if h.Typeflag == tar.TypeReg && strings.TrimPrefix(h.Name, "./") == a.Member {
				return io.ReadAll(io.LimitReader(tr, maxDownload))
			}
		}
	case "zip":
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if f.Name == a.Member && !f.FileInfo().IsDir() {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, maxDownload))
			}
		}
	default:
		return nil, fmt.Errorf("unsupported archive type %q", a.Archive)
	}
	return nil, fmt.Errorf("archive does not contain %s", a.Member)
}
