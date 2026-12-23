package engine

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/midsonlajeanty/releaseguard/internal/model"
)

const StateDir = ".releaseguard"

var runIDPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$`)

type Store struct {
	Root string
}

// IsRunRef reports whether ref names a stored run rather than a file path.
func IsRunRef(ref string) bool { return ref == "" || ref == "latest" || runIDPattern.MatchString(ref) }

// checkStateDir refuses state directories that are not real directories: a repository could
// commit them as links and redirect run state and reviews outside the project.
func checkStateDir(root string) error {
	for _, dir := range []string{filepath.Join(root, StateDir), filepath.Join(root, StateDir, "runs")} {
		info, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory (a link or a file); remove it to audit this project", dir)
		}
	}
	return nil
}

func (s Store) dir(parts ...string) string {
	return filepath.Join(append([]string{s.Root, StateDir}, parts...)...)
}

func (s Store) CreateRun(id string) (string, error) {
	if err := checkStateDir(s.Root); err != nil {
		return "", err
	}
	dir := s.dir("runs", id)
	if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0o700); err != nil {
		return "", fmt.Errorf("create run directory: %w", err)
	}
	if f, err := os.OpenFile(s.dir(".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
		_, _ = f.WriteString("*\n!.gitignore\n!reviews.json\n")
		_ = f.Close()
	}
	return dir, nil
}

func (s Store) RunDir(id string) string { return s.dir("runs", id) }

func (s Store) Save(run *model.AuditRun) error {
	data, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(s.RunDir(run.RunID), "run.json"), data); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(s.RunDir(run.RunID), "run.seal"), []byte(sealBytes(data))); err != nil {
		return err
	}
	return WriteFileAtomic(s.dir("latest"), []byte(run.RunID+"\n"))
}

func (s Store) Load(ref string) (*model.AuditRun, error) {
	if err := checkStateDir(s.Root); err != nil {
		return nil, err
	}
	path, want := ref, ""
	switch {
	case ref == "" || ref == "latest":
		data, err := readStateFile(s.dir("latest"), maxLatestSize)
		if err != nil {
			return nil, ErrNoRun
		}
		id := strings.TrimSpace(string(data))
		if !runIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%s does not hold a run id", s.dir("latest"))
		}
		path, want = filepath.Join(s.RunDir(id), "run.json"), id
	case runIDPattern.MatchString(ref):
		path, want = filepath.Join(s.RunDir(ref), "run.json"), ref
	}
	read := os.ReadFile
	if want != "" {
		read = func(p string) ([]byte, error) { return readStateFile(p, maxRunSize) }
	}
	data, err := read(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w (%s)", ErrNoRun, ref)
		}
		return nil, err
	}
	var run model.AuditRun
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if run.SchemaVersion != model.SchemaVersion {
		return nil, fmt.Errorf("%s uses schema %s, this releaseguard reads %s", path, run.SchemaVersion, model.SchemaVersion)
	}
	if want != "" && run.RunID != want {
		return nil, fmt.Errorf("%s names run %q, not the run of its directory", path, run.RunID)
	}
	return &run, nil
}

const (
	maxLatestSize  = 1 << 10
	maxRunSize     = 1 << 30
	maxReviewsSize = 64 << 20
)

// readStateFile reads only regular files of bounded size, so a state file committed as a link to a device cannot exhaust memory.
func readStateFile(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return os.ReadFile(path) //nolint:gosec // a regular file of the state directory
}

func (s Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir("runs"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && runIDPattern.MatchString(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// WriteFileAtomic replaces the file itself, so a symbolic link planted at path is never followed.
func WriteFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// CheckCurrent refuses a run made on another revision: run files committed or shipped in the repository must not stand in for an audit.
func CheckCurrent(ctx context.Context, root string, run *model.AuditRun) error {
	dir := Store{Root: root}.RunDir(run.RunID)
	data, err := readStateFile(filepath.Join(dir, "run.json"), maxRunSize)
	if err != nil {
		return err
	}
	seal, _ := readStateFile(filepath.Join(dir, "run.seal"), maxLatestSize)
	if !hmac.Equal(seal, []byte(sealBytes(data))) {
		return fmt.Errorf("run %s was not made on this machine (no valid seal): run releaseguard audit, or pass --run to read it anyway", run.RunID)
	}
	if now := Revision(ctx, root); now.Key() != run.Revision.Key() {
		return fmt.Errorf("run %s was made on revision %s, but the project is now at %s: run releaseguard audit again, or pass --run to read an older run", run.RunID, run.Revision.String(), now.String())
	}
	return nil
}

func sealBytes(data []byte) string {
	mac := hmac.New(sha256.New, machineKey())
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}
