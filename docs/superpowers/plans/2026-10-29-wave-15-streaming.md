# Wave 15 — the streaming routes (2026-10-29)

**Goal:** `/api/scans/{id}/events` and `/stream` serve live frames on a real socket, with the
replay and terminal semantics the dashboard expects.

**Spec:** `handleEvents`, `handleStream`, `replayStreamEvents` and `writeSSE`/`writeJSONL`.

## Landed

- The listener can now write a stream: a chunked head (`transfer-encoding: chunked`,
  `connection: close`), each frame chunk-encoded as it is produced, and the terminating
  chunk even when the body errored — a client that never sees it cannot tell a truncated
  stream from a finished one.
- SSE: subscribe before reading the snapshot (the reverse order loses the frame that lands
  between the two, and a lost terminal frame looks like a hung scan), replay the persisted
  progress or a synthetic terminal frame, close on `done`, `: ping` every ten seconds, and
  stop if the scan row is deleted underneath the connection.
- JSONL: replay `scan_start`, `enum_name` for the stored names and `host_live` for alive
  hosts, then follow the hub. It does not close on the terminal frame, matching Go.

## Verification

Three socket-level tests: a finished scan answers SSE with its terminal frame and the
terminating chunk; an unknown scan answers 404 instead of opening a stream; the JSONL route
replays the start and names before following the hub. The route-parity gate still excludes
these two routes — it compares complete bodies, and a streaming response has none.

## Deliberate detail

The JSONL replay emits `host_live` rows from the host table rather than from a shell
payload, because the Rust shell deliberately does not carry row arrays. The event shape is
the same; the reading path is the one the port already uses for tabs.
