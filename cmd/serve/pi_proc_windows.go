//go:build windows

package main

import (
	"os/exec"
	"time"
)

func configurePiProc(cmd *exec.Cmd) {
	cmd.WaitDelay = 10 * time.Second
}

func killPiProc(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
