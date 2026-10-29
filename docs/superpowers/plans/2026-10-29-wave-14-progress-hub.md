# Wave 14 — the progress hub (2026-10-29)

**Goal:** a running scan reports movement — persisted once a second, and fanned out live to
subscribers — so the SSE and JSONL routes have something real to serve.

**Spec:** `internal/platform/hub.go`.

## Landed

- `Hub`: per-scan SSE and JSONL subscriber lists behind one lock, `Subscription` guards that
  unsubscribe on drop, and publish pruning dead receivers.
- `Publisher`: persists a non-terminal frame at most once a second (the store has one
  writer, and a progress UPDATE competes with the crawl's batch writer), always persists a
  terminal frame, and publishes the matching `scan_progress` / `scan_complete` / `scan_error`
  JSONL event.
- `Event`/`StreamEvent` with Go's wire names; the timestamp is RFC3339 at second precision
  (Go writes nanoseconds; a stream consumer parses either).
- The pipeline emits an opening frame before the crawl and a summary frame before the
  terminal one; the queue publishes the terminal frame on failure, which is the one place
  that knows the run was a job.
- `Queue::start_with_hub`, and the server owns a hub shared with its queue.

## Deliberate differences

- **No drops.** Go bounds the channel and evicts the oldest frame for a slow subscriber.
  Rust's channel is unbounded; the writer drains continuously and a closed socket drops its
  receiver, which prunes the subscription. Losing the newest progress frame is the worse
  failure for a dashboard.
- **One terminal frame.** The pipeline's own failure paths deliberately do not publish
  `done(error)`; the queue does. Two terminal frames would close a subscriber that is about
  to be told the same thing again.

## Next

The SSE (`/events`) and JSONL (`/stream`) routes need a streaming response: the current
`Response` is a complete body with a content length and `connection: close`. That listener
change is the next unit, together with the remaining mutating routes.
