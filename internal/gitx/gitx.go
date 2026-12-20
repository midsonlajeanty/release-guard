package gitx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/midsonlajeanty/release-guard/internal/execx"
)

type Repo struct {
	binary string
	root   string
	global []string
}

// Open turns off every command a copied .git directory can make git run: fsmonitor, hooks and content filters.
func Open(ctx context.Context, root string) (*Repo, bool) {
	found, err := exec.LookPath("git")
	if err != nil {
		return nil, false
	}
	binary, err := filepath.Abs(found)
	if err != nil {
		return nil, false
	}
	g := &Repo{binary: binary, root: root, global: []string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull}}
	for _, scope := range []string{"--local", "--worktree"} {
		names, _ := g.Run(ctx, "config", scope, "--includes", "-z", "--name-only", "--get-regexp", `^filter\.`)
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

func (g *Repo) Output(ctx context.Context, maxOutput int, args ...string) ([]byte, error) {
	res, err := execx.Run(ctx, execx.Command{Path: g.binary, Args: append(append([]string{"-C", g.root}, g.global...), args...), Timeout: time.Minute, MaxOutput: maxOutput})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 || res.TimedOut || res.Canceled || res.Truncated {
		return nil, errors.New("git " + args[0] + " failed")
	}
	return res.Stdout, nil
}

func (g *Repo) Run(ctx context.Context, args ...string) (string, bool) {
	out, err := g.Output(ctx, 0, args...)
	if err != nil {
		return "", false
	}
	return strings.TrimRight(string(out), "\r\n"), true
}
