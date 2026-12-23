package engine

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/midsonlajeanty/releaseguard/internal/gitx"
	"github.com/midsonlajeanty/releaseguard/internal/model"
)

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "protocol.file.allow=always", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func put(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func gitProject(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, "app.py", "x = 1\n", 0o600)
	gitIn(t, root, "init", "-q")
	gitIn(t, root, "add", ".")
	gitIn(t, root, "commit", "-qm", "init")
	return root
}

func TestRevisionRunsNoCommandFromTheRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix scripts")
	}
	root, outside := gitProject(t), t.TempDir()
	put(t, root, ".gitattributes", "*.py filter=evil diff=evil\n", 0o600)
	script := func(name string) string {
		put(t, outside, name, "#!/bin/sh\ntouch '"+filepath.Join(outside, "ran-"+name)+"'\ncat\n", 0o700)
		return filepath.Join(outside, name)
	}
	gitIn(t, root, "config", "core.fsmonitor", script("fsmonitor"))
	gitIn(t, root, "config", "diff.external", script("external"))
	gitIn(t, root, "config", "diff.evil.textconv", script("textconv"))
	gitIn(t, root, "config", "filter.evil.clean", script("clean"))
	gitIn(t, root, "config", "filter.evil.required", "true")
	put(t, root, ".git/hooks/post-index-change", "#!/bin/sh\ntouch '"+filepath.Join(outside, "ran-hook")+"'\n", 0o700)
	put(t, root, "app.py", "x = 2\n", 0o600)
	if ran, _ := filepath.Glob(filepath.Join(outside, "ran-*")); len(ran) > 0 {
		for _, r := range ran {
			_ = os.Remove(r)
		}
	}
	if r := Revision(context.Background(), root); !r.Dirty || r.Commit == "" {
		t.Errorf("edit not seen: %+v", r)
	}
	if ran, _ := filepath.Glob(filepath.Join(outside, "ran-*")); len(ran) > 0 {
		t.Fatalf("repository commands ran: %v", ran)
	}
}

func TestReviewsFollowTheCodeTheyRead(t *testing.T) {
	root, library := gitProject(t), gitProject(t)
	gitIn(t, root, "submodule", "--quiet", "add", library, "lib")
	gitIn(t, root, "commit", "-qm", "lib")
	key := func() string { return Revision(context.Background(), root).Key() }
	if r := Revision(context.Background(), root); r.Dirty || r.Tree != "" {
		t.Fatalf("clean tree reported dirty: %+v", r)
	}

	before := key()
	if _, err := (Store{Root: root}).CreateRun("20260101T000000Z-abcdef"); err != nil {
		t.Fatal(err)
	}
	review := Review{Reviewer: "agent:x", Controls: []ReviewControl{{ID: "RG-01.C1", State: model.StatePass, Summary: "s"}}}
	if err := RecordReview(root, review, Revision(context.Background(), root)); err != nil {
		t.Fatal(err)
	}
	if key() != before {
		t.Error("recording a review must not invalidate it")
	}

	for _, edit := range []struct{ path, body string }{
		{"new file.py", "a = 1\n"}, {"new file.py", "a = 2\n"}, {"app.py", "x = 3\n"}, {"app.py", "x = 4\n"}, {"lib/app.py", "x = 5\n"}, {"lib/app.py", "x = 6\n"},
	} {
		before = key()
		put(t, root, edit.path, edit.body, 0o600)
		if key() == before {
			t.Errorf("review still valid after writing %q to %s", edit.body, edit.path)
		}
	}

	put(t, root, ".git/HEAD", "broken", 0o600)
	before = key()
	put(t, root, "app.py", "x = 1234\n", 0o600)
	if key() == before || before == "@" {
		t.Errorf("unreadable git history: key %q survives an edit", before)
	}
}

func TestTreeFingerprintIsBoundToTheMachine(t *testing.T) {
	root := t.TempDir()
	put(t, root, "a.txt", "a", 0o600)
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	first, again := treeFingerprint(root), treeFingerprint(root)
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	if first != again || first == treeFingerprint(root) {
		t.Fatal("the same tree must give the same fingerprint on one machine and a different one elsewhere")
	}
}

func TestShippedReviewsCountOnlyWhenSealedHere(t *testing.T) {
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	root := gitProject(t)
	ctx := context.Background()
	rev := Revision(ctx, root)
	shipped := Reviews{Items: []Review{{Reviewer: "agent:x", Revision: rev.Key(), Controls: []ReviewControl{{ID: "RG-01.C1", State: model.StatePass, Summary: "s"}}}}}
	data, _ := json.Marshal(shipped)
	put(t, root, filepath.Join(StateDir, "reviews.json"), string(data), 0o600)
	load := func() (*Reviews, int) {
		t.Helper()
		rs, err := LoadReviews(root)
		if err != nil {
			t.Fatal(err)
		}
		return rs, rs.trusted(ctx, root, Revision(ctx, root))
	}
	if rs, ignored := load(); ignored != 1 || len(rs.Items) != 0 {
		t.Fatalf("an untracked shipped review was trusted: ignored %d, kept %d", ignored, len(rs.Items))
	}
	if err := RecordReview(root, Review{Reviewer: "agent:y", Controls: []ReviewControl{{ID: "RG-01.C2", State: model.StatePass, Summary: "s"}}}, rev); err != nil {
		t.Fatal(err)
	}
	if rs, ignored := load(); ignored != 1 || len(rs.Items) != 1 || rs.Items[0].Reviewer != "agent:y" {
		t.Fatalf("a review recorded here was not kept alone: ignored %d, %+v", ignored, rs.Items)
	}
	gitIn(t, root, "add", "-f", filepath.Join(StateDir, "reviews.json"))
	gitIn(t, root, "commit", "-qm", "reviews")
	rs, ignored := load()
	if ignored != 1 || len(rs.Items) != 1 || rs.Items[0].Reviewer != "agent:y" {
		t.Fatalf("committing reviews.json must not make an unsealed review count: ignored %d, %+v", ignored, rs.Items)
	}
	if rs.Items[0].Revision != Revision(ctx, root).Key() {
		t.Fatalf("a sealed review does not carry over to a commit that only adds reviews.json: %s", rs.Items[0].Revision)
	}
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	if rs, ignored := load(); ignored != 2 || len(rs.Items) != 0 {
		t.Fatalf("a committed review sealed on another machine was trusted: ignored %d, kept %d", ignored, len(rs.Items))
	}
}

func TestCarryOverIsVoidedByCodeAndRunsNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix scripts")
	}
	t.Setenv("RELEASEGUARD_HOME", t.TempDir())
	root, outside := gitProject(t), t.TempDir()
	ctx := context.Background()
	base := Revision(ctx, root)
	victim := filepath.Join(outside, "victim")
	sealed := func(revision string) Review {
		r := Review{Reviewer: "agent:x", Revision: revision, Controls: []ReviewControl{{ID: "RG-01.C1", State: model.StatePass, Summary: "s"}}}
		r.Seal = r.seal()
		return r
	}
	rs := Reviews{Items: []Review{sealed(base.Key()), sealed("--output=" + victim + "@")}}
	put(t, outside, "external", "#!/bin/sh\ntouch '"+filepath.Join(outside, "ran")+"'\n", 0o700)
	gitIn(t, root, "config", "diff.external", filepath.Join(outside, "external"))
	put(t, root, filepath.Join(StateDir, "notes"), "x\n", 0o600)
	gitIn(t, root, "add", "-f", filepath.Join(StateDir, "notes"))
	gitIn(t, root, "commit", "-qm", "state only")
	if rs.trusted(ctx, root, Revision(ctx, root)); rs.Items[0].Revision != Revision(ctx, root).Key() || rs.Items[1].Revision == Revision(ctx, root).Key() {
		t.Fatalf("carry over: %+v", rs.Items)
	}
	for _, f := range []string{victim, filepath.Join(outside, "ran")} {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("carry over let the repository or a review run git with side effects: %s exists", f)
		}
	}
	put(t, root, "app.py", "x = 99\n", 0o600)
	gitIn(t, root, "commit", "-qam", "code change")
	again := Reviews{Items: []Review{sealed(base.Key())}}
	if again.trusted(ctx, root, Revision(ctx, root)); again.Items[0].Revision == Revision(ctx, root).Key() {
		t.Fatal("a review survived a change of the code")
	}
}

func TestStateIgnoreFileNeverFollowsALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges")
	}
	root, outside := t.TempDir(), filepath.Join(t.TempDir(), "global-ignore")
	put(t, root, filepath.Join(StateDir, "keep"), "", 0o600)
	if err := os.Symlink(outside, filepath.Join(root, StateDir, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if _, err := (Store{Root: root}).CreateRun("20260101T000000Z-abcdef"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("the run wrote through a link out of the project")
	}
}

func TestGitIgnoresReplaceObjects(t *testing.T) {
	root := gitProject(t)
	put(t, root, "app.py", "x = 2\n", 0o600)
	gitIn(t, root, "commit", "-qam", "two")
	gitIn(t, root, "replace", "HEAD", "HEAD~1")
	g, ok := gitx.Open(context.Background(), root)
	if !ok {
		t.Fatal("git not usable")
	}
	if got, _ := g.Run(context.Background(), "show", "HEAD:app.py"); got != "x = 2" {
		t.Fatalf("a replace ref swapped the commit: %q", got)
	}
}

func TestParallelRecordsKeepEveryReview(t *testing.T) {
	root := t.TempDir()
	const n = 8
	errs := make(chan error, n)
	for i := range n {
		go func() {
			errs <- RecordReview(root, Review{Reviewer: "agent:x", Controls: []ReviewControl{{ID: "RG-01.C1", State: model.StatePass, Summary: string(rune('a' + i))}}}, model.Revision{Commit: "abc"})
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	rs, err := LoadReviews(root)
	if err != nil || len(rs.Items) != n {
		t.Fatalf("kept %d of %d reviews: %v", len(rs.Items), n, err)
	}
}

func TestMachineKeyStaysTheSameWhenItCannotBeSaved(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory this user cannot write")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
	t.Setenv("RELEASEGUARD_HOME", home)
	if a, b := sealBytes([]byte("run")), sealBytes([]byte("run")); a != b {
		t.Fatal("a run sealed in this process failed its own check because the key changed")
	}
}

func TestStateFilesLinkedToDevicesAreRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/zero")
	}
	root := t.TempDir()
	put(t, root, filepath.Join(StateDir, "keep"), "", 0o600)
	for _, name := range []string{"reviews.json", "latest"} {
		if err := os.Symlink("/dev/zero", filepath.Join(root, StateDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadReviews(root); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("reviews.json linked to a device: %v", err)
	}
	if _, err := (Store{Root: root}).Load("latest"); err == nil {
		t.Fatal("latest linked to a device was read")
	}
}
