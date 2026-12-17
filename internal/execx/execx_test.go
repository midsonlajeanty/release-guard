package execx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func shell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("posix shell required")
	}
	p, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	return p
}

func TestRunRejectsRelativePath(t *testing.T) {
	if _, err := Run(context.Background(), Command{Path: "sh"}); err == nil {
		t.Fatal("expected error for relative path")
	}
}

func TestRunDoesNotInterpretShellMetacharacters(t *testing.T) {
	echo, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not found")
	}
	res, err := Run(context.Background(), Command{Path: echo, Args: []string{"a; rm -rf / $(id)"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got != "a; rm -rf / $(id)" {
		t.Fatalf("argument was interpreted: %q", got)
	}
}

func TestRunTimeoutKillsProcessGroup(t *testing.T) {
	sh := shell(t)
	start := time.Now()
	res, err := Run(context.Background(), Command{Path: sh, Args: []string{"-c", "sleep 30 & sleep 30"}, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("process group was not killed promptly")
	}
}

func TestRunTimeoutLetsTheToolCleanUpButNotStay(t *testing.T) {
	sh := shell(t)
	marker := filepath.Join(t.TempDir(), "cleaned")
	script := "trap 'echo done > \"$0\"' TERM; while :; do sleep 0.1; done"
	start := time.Now()
	res, err := Run(context.Background(), Command{Path: sh, Args: []string{"-c", script, marker}, Timeout: 300 * time.Millisecond})
	if err != nil || !res.TimedOut {
		t.Fatalf("timed out %v, error %v", res.TimedOut, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("the tool had no chance to clean up")
	}
	if time.Since(start) > 10*time.Second {
		t.Error("a tool that ignores the first signal was not killed")
	}
}

func TestRunTimeoutCanInterrupt(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "cleaned")
	script := "trap 'echo done > \"$0\"; exit' INT; while :; do sleep 0.1; done"
	res, err := Run(context.Background(), Command{Path: shell(t), Args: []string{"-c", script, marker}, Timeout: 300 * time.Millisecond, Interrupt: true})
	if err != nil || !res.TimedOut {
		t.Fatalf("timed out %v, error %v", res.TimedOut, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("the tool was not interrupted")
	}
}

func TestRunCapsOutput(t *testing.T) {
	sh := shell(t)
	res, err := Run(context.Background(), Command{Path: sh, Args: []string{"-c", "head -c 100000 /dev/zero"}, MaxOutput: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != 1000 || !res.Truncated {
		t.Fatalf("expected 1000 truncated bytes, got %d truncated=%v", len(res.Stdout), res.Truncated)
	}
}

func TestRunScrubsEnvironment(t *testing.T) {
	sh := shell(t)
	t.Setenv("RG_TEST_SECRET", "leak")
	res, err := Run(context.Background(), Command{Path: sh, Args: []string{"-c", "echo ${RG_TEST_SECRET:-none}"}, Env: map[string]string{"RG_ALLOWED": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "none" {
		t.Fatal("unlisted environment variable leaked to child process")
	}
}

func TestRunReportsExitCode(t *testing.T) {
	sh := shell(t)
	res, err := Run(context.Background(), Command{Path: sh, Args: []string{"-c", "exit 3"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code %d", res.ExitCode)
	}
}
