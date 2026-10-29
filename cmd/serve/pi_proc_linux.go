//go:build linux

package main

import (
	"os/exec"
	"syscall"
	"time"
)

// configurePiProc starts Pi in its own process group so a shutdown can reach
// the bash/tool children it spawns, and arms Pdeathsig so an abruptly killed
// dashboard (the documented SIGTERM stop) takes Pi with it instead of leaving
// an orphan session reporting into a dead server.
func configurePiProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 10 * time.Second
}

func killPiProc(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
