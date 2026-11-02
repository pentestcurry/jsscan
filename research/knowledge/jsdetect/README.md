# jsdetect pack — authoring

JS credential/detection knowledge for the Go crawler (`internal/secrets`).

Each detector is a fenced `json` block in `detectors/<family>.md`. The block is the record;
the prose around it is the citation and the reasoning. Build parses every block.

| Field | Rule |
| --- | --- |
| `id` | `jsdetect.<type>` |
| `type` | The registry type name (must exist in `internal/secrets`) |
| `pattern`, `flags` | RE2-compatible |
| `severity` | `info` … `critical` |
| `validator` | Go function name, or empty |
| `verifier` | `{kind, check}`; `kind=none` with a reason is valid |
| `bench_rows` | Rows in `testdata/bench_self.csv` |
| `public_by_design` | Publishable values are not findings |
| `safety` | Always `passive` for a detector |
| `status` | `implemented`, `queued`, `out_of_scope`, `retired` |
| `reviewed_at` | Required for `implemented` |
| `source`, `source_url`, `retrieved_at` | Citation |

## Wave status

Wave 1 is **metadata + parity**, not a pattern migration. Detection still runs from Go code;
the pack records what exists, what is queued and why. The parity test fails if a registry type
is neither in the pack nor in the explicit unmigrated list. Moving the regexes out of Go is
wave 5, gated on the bench staying at 191 rows / 1.0000 / 1.0000.

## Evidence map

The numbered files under `research/` are the citations, not compiled input. Every detector
record names its own `source`; this table says which document a family came from.

| Evidence | What it supports |
| --- | --- |
| `17-ai-provider-detectors.md` | `detectors/ai.md` — the eight AI providers, their exact shapes and verifiers |
| `18-uncatalogued-credential-families.md` | `detectors/providers.md` — Contentful, Doppler, Airtable, Mailgun, Notion, Supabase, Gemini |
| `01-catalogue-delta.md` | coverage against gitleaks/trufflehog, the seven real gaps, public-by-design traps |
| `03-bundle-credentials.md` | which families actually ship in bundles; verification policy; the webhook exception |
| `07-corpus-baseline.md` | the measured corpus every threshold is judged against |
| `09-context-detector.md` | `credential_context_string` and the 40-character cap |
| `15-the-bundle-secret-studies.md` | the external study re-read; what it found and what it missed |
| `02`, `04`, `05`, `06`, `08`, `10–14`, `16` | scanner backlog and measurements; cite when a detector or bench row depends on them |

`unmigrated.json` is the explicit list of registry types that still have no detector record —
114 at this build. A type moves out of that list only by gaining a record or a stated reason;
the parity test fails otherwise.

## Negative results

`negative-results.md` holds rejected hypotheses (the base64 tier is the first). They are rows
with `status=retired`, `outcome=rejected`, and the measuring tool.
