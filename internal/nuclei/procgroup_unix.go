//go:build unix

package nuclei

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// configureExecProcGroup arms a Context command with a whole-process-group kill.
//
// exec.CommandContext kills only the direct child. Nuclei's template engine spawns
// worker goroutines around child processes, and its update checker can exec helpers,
// so after a stop or stage timeout the direct child can die while leftovers survive
// holding the command's stdout pipes — and the JSONL decoder blocks forever draining
// them, wedging the runner goroutine past any timeout. Starting the child in its own
// process group makes every descendant addressable: Cancel SIGKILLs the whole group
// when the context fires, and WaitDelay force-closes the pipes if something still
// refuses to die.
//
// Mirrors internal/enum's helper of the same name; the scan-facing wrapper lives here
// so this package stays standalone rather than importing the enumeration tree for
// five lines.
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
