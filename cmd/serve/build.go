package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"sync"
)

// The dashboard's UI is embedded in the binary, so a rebuilt binary serves a
// different UI while a browser tab keeps the old one. The tab then renders
// yesterday's data and nobody notices: a scan page that still shows the
// previous run's counts looks like a data bug, not a stale page.
//
// The fix is a build stamp: a hash of the embedded UI, served two ways.
//
//	GET /api/build        the stamp the RUNNING server serves
//	<meta jsscan-build>  the stamp the PAGE was served with
//
// A page that sees two different stamps knows the dashboard was rebuilt
// underneath it and says so, instead of quietly showing stale numbers.
var (
	buildOnce sync.Once
	buildID   string
)

// buildStamp is the hash of the embedded UI. It changes when the UI changes
// and stays stable across restarts of the same binary, so a restarted server
// does not nag a page that is already current.
func buildStamp() string {
	buildOnce.Do(func() {
		h := sha256.New()
		_ = fs.WalkDir(uiFS, "ui", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			data, readErr := uiFS.ReadFile(path)
			if readErr != nil {
				return nil
			}
			// The name is hashed too, so a renamed file changes the stamp.
			h.Write([]byte(path))
			h.Write([]byte{0})
			h.Write(data)
			h.Write([]byte{0})
			return nil
		})
		buildID = hex.EncodeToString(h.Sum(nil))[:12]
	})
	return buildID
}
