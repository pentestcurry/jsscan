// Package testtemp gives tests a temporary directory that cleans up
// reliably on Windows.
//
// t.TempDir's cleanup is a single os.RemoveAll. On Windows a just-written
// file can still be held open for a moment by an indexer or a scanner, and
// the delete is then deferred: the removal reports "the directory is not
// empty" and the test fails — even though the test itself passed. It showed
// up as a different test failing on each run (the build-stamp test, the
// policy write, the policy approve), which is the signature of an
// environment race rather than a defect in any one test.
//
// The directory here is removed with a short retry loop, so a deferred
// delete is waited out instead of failing the run. A leftover temp directory
// is harmless; a red suite is not.
package testtemp

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Dir returns a temporary directory and registers its removal. Use it in
// place of t.TempDir() wherever the test writes files.
func Dir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "jsscan-test-")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { Remove(dir) })
	return dir
}

// Remove deletes a directory, retrying briefly while a handle is released.
func Remove(dir string) {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	// One last attempt after the wait, so a directory that is only
	// momentarily busy still goes away.
	_ = os.RemoveAll(dir)
}

// Sub returns a path inside dir, creating the parent directories.
func Sub(t *testing.T, dir string, parts ...string) string {
	t.Helper()
	full := filepath.Join(append([]string{dir}, parts...)...)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("create %s: %v", filepath.Dir(full), err)
	}
	return full
}
