# Wave 8 — render (2026-10-29)

**Goal:** the browser pass and the canary search, with the same bounds and the same
process-group kill.

**Spec:** `internal/render/render.go`, `canary.go`, their tests.

## Landed

- `find` — `JSSCAN_BROWSER` wins and is checked as a readable file; then the usual binary
  names on PATH; then the Windows install paths a WSL2 session can reach.
- `render` — headless Chrome, `--dump-dom`, a temporary profile dir, an 8 MiB output cap,
  a per-URL deadline, and a kill that takes the process group (the child leads its own
  group; the group is signalled through `kill -KILL -<pid>` because the workspace forbids
  `unsafe` and `libc::kill` is unsafe). Partial DOM is returned when the deadline fires,
  because "the page had nothing in it" and "the browser never answered" are different
  facts.
- Canary: the 14-character marker, up to twenty hits with a ±100-byte snippet, and the
  structural context (`text node of <div>`, `attribute <img>`, `script body`, `template
  content`, `textarea`, `style body`).

All canary tests and the four portable render tests are transcribed; the timeout test
asserts the deadline preempts a hanging stub browser.

## Deliberate detail

The Go kill is `syscall.Kill(-pgid, SIGKILL)`. Rust cannot reach that without `unsafe`,
which the workspace forbids, so the group is signalled by the `kill` utility with a
negative pid. Same effect, no unsafe, and the external tool is already a dependency of
every POSIX system this runs on.
