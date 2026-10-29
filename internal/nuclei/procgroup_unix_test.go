//go:build unix

package nuclei

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"testing"
	"time"
)

// TestProcessGroupKillOnCancel pins the group-kill contract: cancelling the context
// must end the whole process tree, so nothing survives holding the command's stdout
// pipes and the JSONL decoder never wedges draining them. The child is a shell with a
// long-lived grandchild because the grandchild is the pipe holder that makes the old
// child-only kill hang; with the group kill, closing comes back well within seconds,
// without it reads drain until WaitDelay.
func TestProcessGroupKillOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "echo started; sleep 30 & wait")
	configureExecProcGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("no /bin/sh equivalent available: %v", err)
	}

	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if line != "started\n" {
		t.Fatalf("expected the echo line before cancelling, got %q", line)
	}

	cancel() // Cancel SIGKILLs the group; read the rest and measure how fast EOF comes.
	start := time.Now()
	if _, err := io.Copy(io.Discard, stdout); err != nil {
		t.Logf("read error (fine, the pipe was force-closed): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stdout stayed open %v after cancel — an orphaned grandchild is still holding the pipe", elapsed)
	}
	_ = cmd.Wait()
}
