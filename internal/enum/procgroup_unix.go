//go:build unix

package enum

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// configureExecProcGroup arms a Context command with a whole-process-group kill.
//
// exec.CommandContext kills only the direct child. On Linux several of the tools this
// package wraps run behind a #!/bin/sh wrapper (a Kali amass, for example), so after a
// context cancel or source timeout the wrapper dies while the real binary and its
// children survive as orphans holding the command's stdout pipes — and cmd.Output()
// blocks forever on that drain, wedging the runner goroutine past any timeout. Starting
// the child in its own process group makes every descendant addressable: Cancel
// SIGKILLs the whole group when the context fires, and WaitDelay force-closes the pipes
// if something still refuses to die.
func configureExecProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 10 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
