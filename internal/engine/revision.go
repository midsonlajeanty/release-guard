package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/discovery"
	"github.com/midsonlajeanty/release-guard/internal/execx"
	"github.com/midsonlajeanty/release-guard/internal/model"
)

const gitlinkMode = "160000 "

type gitRepo struct {
	binary string
	root   string
	global []string
}

func Revision(ctx context.Context, root string) model.Revision {
	g, ok := openGit(ctx, root)
	if !ok {
		return model.Revision{Tree: treeFingerprint(root)}
	}
	commit, ok := g.run(ctx, "rev-parse", "--verify", "HEAD")
	if !ok {
		return model.Revision{Tree: treeFingerprint(root)}
	}
	r := model.Revision{VCS: "git", Commit: commit}
	r.Branch, _ = g.run(ctx, "rev-parse", "--abbrev-ref", "HEAD")
	r.Tag, _ = g.run(ctx, "describe", "--tags", "--exact-match")
	tree, ok := g.changes(ctx)
	if !ok {
		tree = treeFingerprint(root)
	}
	r.Dirty, r.Tree = tree != "", tree
	return r
}

// openGit turns off every command a copied .git directory can make git run: fsmonitor, hooks and content filters.
func openGit(ctx context.Context, root string) (*gitRepo, bool) {
	found, err := exec.LookPath("git")
	if err != nil {
		return nil, false
	}
	binary, err := filepath.Abs(found)
	if err != nil {
		return nil, false
	}
	g := &gitRepo{binary: binary, root: root, global: []string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull}}
	for _, scope := range []string{"--local", "--worktree"} {
		names, _ := g.run(ctx, "config", scope, "--includes", "-z", "--name-only", "--get-regexp", `^filter\.`)
		for _, name := range strings.Split(names, "\x00") {
			dot := strings.LastIndex(name, ".")
			if dot < 0 {
				continue
			}
			driver := name[:dot]
			if strings.Contains(driver, "=") {
				return nil, false
			}
			g.global = append(g.global, "-c", driver+".clean=", "-c", driver+".process=", "-c", driver+".required=false")
		}
	}
	return g, true
}

func (g *gitRepo) run(ctx context.Context, args ...string) (string, bool) {
	res, err := execx.Run(ctx, execx.Command{Path: g.binary, Args: append(append([]string{"-C", g.root}, g.global...), args...), Timeout: time.Minute})
	if err != nil || res.ExitCode != 0 || res.TimedOut || res.Canceled || res.Truncated {
		return "", false
	}
	return strings.TrimRight(string(res.Stdout), "\r\n"), true
}

// changes returns a hash of everything that differs from HEAD, or an empty string for a clean tree.
func (g *gitRepo) changes(ctx context.Context) (string, bool) {
	top, ok := g.run(ctx, "rev-parse", "--show-toplevel")
	if !ok {
		return "", false
	}
	top = filepath.FromSlash(top)
	status, ok := g.run(ctx, "status", "--porcelain", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=dirty", "--", ":/", ":(exclude)"+StateDir)
	if !ok {
		return "", false
	}
	index, ok := g.run(ctx, "ls-files", "--stage", "--full-name", "-z", "--", ":/")
	if !ok {
		return "", false
	}
	sum := sha256.New()
	dirty := false
	for _, entry := range strings.Split(status, "\x00") {
		if len(entry) < len("XY p") {
			continue
		}
		dirty = true
		fmt.Fprintf(sum, "%s\x00", entry)
		hashPath(sum, filepath.Join(top, filepath.FromSlash(entry[3:])))
	}
	for _, entry := range strings.Split(index, "\x00") {
		_, rel, _ := strings.Cut(entry, "\t")
		dir := filepath.Join(top, filepath.FromSlash(rel))
		if !strings.HasPrefix(entry, gitlinkMode) || !isCheckout(dir) {
			continue
		}
		if sub := Revision(ctx, dir); sub.Dirty || sub.Commit == "" {
			dirty = true
			fmt.Fprintf(sum, "%s\x00%s\x00", rel, sub.Key())
		}
	}
	if !dirty {
		return "", true
	}
	return hex.EncodeToString(sum.Sum(nil))[:16], true
}

// isCheckout refuses symbolic links, which could lead back to the parent repository without end.
func isCheckout(dir string) bool {
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return false
	}
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

func hashPath(w io.Writer, p string) {
	fi, err := os.Lstat(p)
	if err != nil {
		fmt.Fprint(w, "absent\x00")
		return
	}
	fmt.Fprintf(w, "%s\x00%d\x00", fi.Mode(), fi.Size())
	switch {
	case fi.IsDir():
		fmt.Fprint(w, treeFingerprint(p))
	case fi.Mode()&fs.ModeSymlink != 0:
		target, _ := os.Readlink(p)
		fmt.Fprint(w, target)
	case fi.Mode().IsRegular():
		f, err := os.Open(p)
		if err != nil {
			fmt.Fprint(w, fi.ModTime().UnixNano())
			return
		}
		defer f.Close()
		_, _ = io.Copy(w, f)
	}
}

func treeFingerprint(root string) string {
	sum := sha256.New()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && p != root && discovery.InIgnoredDir(filepath.ToSlash(mustRel(root, p))+"/") {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			fmt.Fprintf(sum, "%s\x00%d\x00%d\n", mustRel(root, p), fi.Size(), fi.ModTime().UnixNano())
		}
		return nil
	})
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

func mustRel(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return rel
}
