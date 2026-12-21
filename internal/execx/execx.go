package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const DefaultMaxOutput = 64 << 20

type Command struct {
	Path      string
	Args      []string
	Dir       string
	Env       map[string]string
	Timeout   time.Duration
	MaxOutput int
	// Interrupt stops the command with SIGINT, for tools that only clean up after a Ctrl+C.
	Interrupt bool
}

type Result struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Duration  time.Duration
	TimedOut  bool
	Canceled  bool
	Truncated bool
}

var ErrNotAbsolute = errors.New("command path must be absolute")

var inheritedEnv = []string{"PATH", "HOME", "USERPROFILE", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "APPDATA", "LOCALAPPDATA", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"}

// Scanners call git too: a copied .git must not make it run a command, fetch missing objects or swap commits through refs/replace.
var safeGitEnv = []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.fsmonitor", "GIT_CONFIG_VALUE_0=false", "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1"}

func Run(ctx context.Context, c Command) (Result, error) {
	if !filepath.IsAbs(c.Path) {
		return Result{}, fmt.Errorf("%w: %q", ErrNotAbsolute, c.Path)
	}
	for _, a := range c.Args {
		if strings.ContainsRune(a, 0) {
			return Result{}, errors.New("argument contains NUL byte")
		}
	}
	if c.MaxOutput <= 0 {
		c.MaxOutput = DefaultMaxOutput
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if c.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(runCtx, c.Path, c.Args...) // nosemgrep: dangerous-exec-command
	cmd.Dir = c.Dir
	cmd.Env = buildEnv(c.Env)
	cmd.Stdin = nil
	stdout := &capWriter{max: c.MaxOutput}
	stderr := &capWriter{max: 1 << 20}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	configureProcess(cmd, c.Interrupt)
	cmd.WaitDelay = 3 * time.Second

	start := time.Now()
	err := cmd.Run()
	if runCtx.Err() != nil {
		killGroup(cmd)
	}
	res := Result{
		Stdout:    stdout.buf.Bytes(),
		Stderr:    stderr.buf.Bytes(),
		Duration:  time.Since(start),
		Truncated: stdout.truncated,
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		return res, nil
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		res.Canceled = true
		return res, nil
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return res, err
	}
	return res, nil
}

func buildEnv(extra map[string]string) []string {
	env := make([]string, 0, len(inheritedEnv)+len(safeGitEnv)+len(extra))
	env = append(env, safeGitEnv...)
	for _, k := range inheritedEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func LookPath(name string, extraDirs ...string) (string, bool) {
	for _, d := range extraDirs {
		p := filepath.Join(d, exeName(name))
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, true
		}
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	return abs, true
}

func exeName(name string) string {
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".exe") {
		return name + ".exe"
	}
	return name
}

type capWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if room <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		w.buf.Write(p[:room])
		w.truncated = true
		return len(p), nil
	}
	return w.buf.Write(p)
}
