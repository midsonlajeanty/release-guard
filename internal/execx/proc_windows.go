//go:build windows

package execx

import "os/exec"

func configureProcess(*exec.Cmd) {}

func killGroup(*exec.Cmd) {}
