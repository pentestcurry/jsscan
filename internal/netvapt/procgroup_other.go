//go:build !unix

package netvapt

import (
	"os"
	"os/exec"
	"time"
)

// configureExecProcGroup is the Windows fallback: kill the direct child and let
// WaitDelay force-close the pipes. This keeps CGO_ENABLED=0 builds and tests
// working on a platform where the helper cannot open raw sockets anyway.
func configureExecProcGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 10 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return cmd.Process.Kill()
	}
}
