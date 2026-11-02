# Knowledge lifecycle

`propose → validate → review → promote → pin → retire`

## 1. Propose

Watched sources write to `incoming/`, never to production rows:

```
research/knowledge/<pack>/incoming/<source>/<YYYY-MM-DD>-<slug>.md
```

Sources: nmap `script.db` + NSE docs, nuclei templates, NVD/KEV/EPSS, gitleaks and trufflehog
detector trees, provider documentation, WSTG/PTES revisions, vendor advisories.

`watch.py` fetches, hashes and diffs; it never promotes. A source whose hash changed without a
new `retrieved_at` fails the build.

## 2. Validate

`validate.py` rejects:

- unknown enum values, missing required fields, duplicate ids;
- non-contiguous scenario numbering, duplicate scenarios within a port;
- `status=implemented` without `reviewed_at`, `source`, valid tools/interpreter;
- `safety=state_changing` without `rollback`, or any unsafe row claiming `implemented`;
- retired rows without `outcome` and `reason`;
- a row citing a source absent from `sources.lock.json`.

## 3. Review

A human moves the row out of `incoming/` (or edits it in place) and sets `status`, `safety`,
`reviewed_at` and the citation. `promote.py` requires a reviewer name and refuses an
`implemented` row whose tools/interpreter are not implemented.

## 4. Promote

`build.py` compiles Markdown into `data/knowledge/`. The artifact diff is committed with the
source diff. `build.py --check` fails if the committed artifact differs from a fresh build.

## 5. Pin

At engagement/scan creation, the runtime writes the pack's `knowledge_version`. Every
hypothesis, check and finding copies `scenario_id`, `row_hash` and the version. A negative
result is therefore tied to the exact row that suggested the test.

## 6. Retire

Rows are never deleted. A row that is wrong, superseded or unsafe becomes:

```yaml
status: retired
outcome: rejected | superseded | unsafe | duplicate
reason: "..."
retired_at: YYYY-MM-DD
superseded_by: <new id or empty>
```

Retired rows remain resolvable for history and are excluded from new hypotheses and gaps.

## Negative results

A rejected hypothesis is a first-class record, not a deleted paragraph. Example: the base64
hypothesis is `jsdetect.negative.base64_nested`, `status=retired`, `outcome=rejected`, with the
measuring tool and date. It stays in the catalog so nobody re-tests it blindly.

## Emergency withdrawal

If a shipped row is found unsafe, set `status=out_of_scope` (or `retired` with
`outcome=unsafe`) and rebuild. The runtime stops offering it immediately; the pin keeps old
findings explainable.
