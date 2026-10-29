# Wave 10 — harnesspolicy (2026-10-29)

**Goal:** the policy draft exists in Rust and produces the same file Go would, on the same
scope derivation the runner applies.

**Spec:** `internal/harnesspolicy/harnesspolicy.go`, `harnesspolicy_test.go`.

## Landed

- `Policy`/`Scope`/`Entry`/`Proposal` with Go's wire names, the four standard restrictions,
  and the 25-line cap with its omission note.
- `build` and `build_at_start`: operator link governs, platform `Matched` entries only for
  host-shaped names under the domain, derived scope from `jsscan-vdp`, and the note for
  every exclusion decision (outside domain, covers the target, parent programme, cap).
- `parse` (defaults absent scope arrays to empty), `validate` (field presence and element
  types, including `allow_scan_start`), `domain`, and `write` (atomic, one `.prev`
  generation, failed validation never clobbers the file).

## Verification

Twelve tests transcribed from the Go suite, including the one that expects the upstox probe
page to yield seven out-of-scope domains — which exercises the vdp miner through the draft —
and the one that keeps the scanned domain out of `scope.out` so the gate cannot refuse the
very scan the policy describes.

## Deliberate detail

`vdp_url` checks the operator page, then security.txt's Policy, then any page URL, then a
probe URL, then the programme URL — Go's order, because the pointer's meaning is "the text
that governs", and an operator link outranks a discovered one.
