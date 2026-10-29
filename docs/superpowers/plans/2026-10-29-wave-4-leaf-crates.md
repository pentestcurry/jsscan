# Wave 4 — registry and the leaf crates (2026-10-29)

**Goal:** the platform's tool list is real, and the small crates that other waves consume exist
with their Go behaviour pinned — not stubs.

**Spec:** `internal/module`, `cmd/serve/modules.go`, `internal/astsink`, `internal/correlate`,
`internal/brute`.

**Gate:** `./scripts/rust-gate.sh`; `scripts/parity-routes.sh` for `/api/modules`; a value
comparison for that route (keys are not the contract).

## Landed

- `jsscan-module` — Descriptor (`home_href` on the wire), Registry with Go's validation
  (URL-safe unique ids, required category, one default), `base()`.
- Server — registers jsscan and netvapt in Go's order; `/api/modules` answers brand + list;
  response is value-identical to Go.
- `jsscan-astsink` — the five buckets over a line window, byte offsets, OG object props keep
  their original case.
- `jsscan-correlate` — funnel, bound endpoints, blast radius, unbound orphans, sink
  distribution, over the store's read handle.
- `jsscan-brute` — permutator, wordlist combiner, hostname validity, default wordlist.

## Deviations, with reasons

- `harnesspolicy` cannot be ported before `vdp`: it takes `vdp.Record` and calls
  `DeriveHostScope`, `HasOperatorPolicy` and `IsOperatorSource`. It moves to the vdp wave.
- `pimodel` is self-contained but only consumed by the agent model route; it moves to the
  agent wave with its route.
- `brute.DNSBruteforceSource` needs a resolver client, which the Rust tree does not have
  (`jsscan-net` carries the wire codec only). The source lands with enum, where the DNS
  client does; the permutation logic, which is the part with the behaviour, is pinned now.

A half-ported crate that cannot be called is worse than one that is honestly absent: the
registry would list a tool whose dependency does not exist.
