//go:build !unix

package nuclei

import (
	"os"
	"os/exec"
	"time"
)

// Windows fallback: Unix process groups are not addressable here, so the direct child
// is killed on cancel and WaitDelay bounds the pipe drain. This keeps the
// CGO_ENABLED=0 build and test path usable on a Windows checkout without making
// configureExecProcGroup caller-conditional.
func configureExecProcGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 10 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return cmd.Process.Kill()
	}
}
