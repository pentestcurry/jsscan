//go:build unix

package netvapt

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// configureExecProcGroup arms a Context command with a whole-process-group kill.
//
// This is the same contract as internal/enum and internal/nuclei (AGENTS.md:93):
// exec.CommandContext kills only the direct child, so a helper that spawned
// anything would survive a cancel and hold the stdout pipe open. The probe does
// not spawn children today, but the cost of the rule is five lines and the cost
// of forgetting it is a wedged runner goroutine.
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
