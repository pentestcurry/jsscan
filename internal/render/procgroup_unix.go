//go:build unix

package render

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// configureExecProcGroup arms a Context command with a whole-process-group kill.
//
// exec.CommandContext kills only the direct child, and a browser is never one process:
// the renderer, the zygote, the GPU and network helpers, and every child they spawn
// sit below it. Killing the direct child alone leaves the rest holding the stdout pipe
// this package is draining, so a deadline would return the timeout only after the
// leftovers exited on their own — which, for a page stuck in a render loop, is never.
// Starting the child in its own process group makes every descendant addressable, and
// WaitDelay force-closes the pipe if something still refuses to die.
//
// Mirrors internal/nuclei's helper of the same name; duplicated so this package stays
// standalone rather than importing the nuclei tree for five lines.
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
