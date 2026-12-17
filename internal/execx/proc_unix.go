//go:build !windows

package execx

import (
	"os/exec"
	"syscall"
)

// configureProcess asks politely first: some tools start children in groups of their own and only they can stop them.
func configureProcess(cmd *exec.Cmd, interrupt bool) {
	signal := syscall.SIGTERM
	if interrupt {
		signal = syscall.SIGINT
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, signal)
	}
}

// killGroup ends what ignored the first signal.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
