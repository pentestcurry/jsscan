package main

import (
	"net/http"
	"runtime/pprof"
)

// handleGoroutines writes the live goroutine stacks.
//
// A crawl can wedge in a non-cooperative call — a cgo parse, a tight loop — where
// the context cancel never lands, so a stop request is accepted and nothing
// changes. Capturing the stack is then the only way to see where it spins.
// SIGQUIT does that but exits the process, and its output is easily lost when
// the server was started without a tty (measured 2026-10-23: the dump went
// nowhere useful), so the same profile is exposed here over the loopback API.
//
// The response is Go's standard goroutine profile (debug=2: one block per
// goroutine, with its state and stack). It is read-only and loopback-only, like
// every other route, and carries no local variable values.
func (s *server) handleGoroutines(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := pprof.Lookup("goroutine").WriteTo(w, 2); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
