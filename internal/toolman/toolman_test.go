package toolman

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
)

func tarGz(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestExtractOnlyDeclaredMember(t *testing.T) {
	data := tarGz(t, map[string]string{"../../evil": "x", "tool": "BINARY", "README": "r"})
	got, err := Extract(data, Asset{Archive: "tar.gz", Member: "tool"})
	if err != nil || string(got) != "BINARY" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := Extract(data, Asset{Archive: "tar.gz", Member: "missing"}); err == nil {
		t.Fatal("expected missing member error")
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("tool.exe")
	w.Write([]byte("EXE"))
	zw.Close()
	if got, err := Extract(zbuf.Bytes(), Asset{Archive: "zip", Member: "tool.exe"}); err != nil || string(got) != "EXE" {
		t.Fatalf("zip: %q %v", got, err)
	}
	if _, err := Extract(nil, Asset{Archive: "sh"}); err == nil {
		t.Fatal("unknown archive types must be refused")
	}
}

func TestDownloadPolicy(t *testing.T) {
	for _, raw := range []string{"http://github.com/x", "https://evil.example/x", "file:///etc/passwd"} {
		u, _ := url.Parse(raw)
		if checkURL(u) == nil {
			t.Errorf("%s must be refused", raw)
		}
	}
}

func TestCatalogIsComplete(t *testing.T) {
	sha := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, r := range Releases() {
		if r.Version == "" || r.License == "" || r.ChecksumSource == "" || len(r.Assets) == 0 {
			t.Errorf("%s incomplete", r.Tool)
		}
		for platform, a := range r.Assets {
			u, err := url.Parse(a.URL)
			if err != nil || checkURL(u) != nil {
				t.Errorf("%s %s: bad URL", r.Tool, platform)
			}
			if !sha.MatchString(a.SHA256) {
				t.Errorf("%s %s: bad sha256", r.Tool, platform)
			}
			if a.Archive != "raw" && a.Member == "" {
				t.Errorf("%s %s: archive without member", r.Tool, platform)
			}
		}
	}
}

func TestInstallRejectsChecksumMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("tampered")) }))
	defer srv.Close()
	m := &Manager{Dir: t.TempDir(), Client: srv.Client()}
	data, err := m.download(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(data, Asset{URL: srv.URL, SHA256: "00"}); !errors.Is(err, ErrChecksum) {
		t.Fatalf("expected checksum error, got %v", err)
	}
}
