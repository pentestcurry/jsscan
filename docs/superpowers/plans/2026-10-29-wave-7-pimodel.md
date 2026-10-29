# Wave 7 — pimodel (2026-10-29)

**Goal:** the agent's model choice can be read and written from Rust, with the same three
files, the same atomic writes and the same privacy sentence.

**Spec:** `internal/pimodel/pimodel.go`, tested by `pimodel_test.go`.

## Landed

- The provider table (ollama local, openrouter, commandcode) with Go's notes, including the
  one that matters: remote means verbatim credentials leave the machine.
- `current` (settings → provider flags, key presence, message), `key`, `apply` (settings,
  optional models entry, auth at 0600), `env_var_for`, `dir`.
- Writes are a temporary sibling plus rename; the key never enters `models.json`, which is
  world-readable.
- All six Go tests are transcribed, including the one asserting a local provider's existing
  `models.json` entry survives — Pi's built-in ollama points at localhost, which inside WSL
  is WSL.

## Not yet, with the reason

`ListModels` and the ollama discovery (`findOllamaHost`, the `/etc/resolv.conf` and
`/proc/net/route` probes). They need an HTTP client and a live endpoint, and their only
consumer is the agent model route, which is not ported. The file half is the part with the
state; the list half lands with its route.
