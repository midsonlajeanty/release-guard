//go:build windows

package execx

import "os/exec"

func configureProcess(*exec.Cmd, bool) {}

func killGroup(*exec.Cmd) {}
