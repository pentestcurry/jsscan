//go:build !unix

package render

import "os/exec"

// configureExecProcGroup is a no-op off unix: the scan tooling is Linux/WSL only, and
// this stub keeps a cross-compile honest rather than failing the build.
func configureExecProcGroup(cmd *exec.Cmd) {}
