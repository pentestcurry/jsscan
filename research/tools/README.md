# research/tools — the measurements, kept reproducible

A research finding nobody can re-run is a rumour. Each tool here produced a
number that a recommendation in this folder rests on.

## `labeler` — the AST labelling measurement

*What it answers:* for every string in a bundle that could **be** a credential,
what is the name it is bound to — and how often does that name say "credential",
say "not a credential", or say nothing at all?

*Result:* `research/08-ast-context.md`. The headline: the AST labelling is a
**precision** lever, not a recall lever — 6% of candidates carry a
credential-shaped label, 11% are explicitly dismissed by their label, and 39%
are unlabelled because the bundle is minified.

*Build and run* (needs cgo — jsluice is a cgo dependency):

```bash
cd research/tools/labeler
go build -o /tmp/labeler .
/tmp/labeler /path/to/*.js
```

*How the sample was drawn* (the estate's own bundles, from the public archive
— not from the target):

```bash
# the archived copies of the estate's JS
curl -sL "https://web.archive.org/cdx/search/cdx?url=<host>/*&output=json&fl=original,timestamp&filter=original:.*\.js&limit=200"
# then, for each row, the body:
curl -sL "https://web.archive.org/web/<timestamp>id_/<original>"
```

*The candidate definition* — a string that could plausibly **be** a credential:
length 20–200, no whitespace, ≥80% alphanumeric, Shannon entropy ≥ 3.2.

## The corpus measurement

`research/07-corpus-baseline.md` is measured through the dashboard's own
read-only export, not through a script in this folder:

```bash
curl -s 'http://127.0.0.1:8080/api/scans/<id>/export?format=secrets' -o sec.tsv
# columns: type, severity, value, entropy, confidence, url, occurrences
cut -f1 sec.tsv | sort | uniq -c | sort -rn     # the type distribution
cut -f3 sec.tsv | sort -u | wc -l                # the distinct values
```

## The archive measurement

`research/06-evidence-layer-gaps.md` is measured with one passive CDX index
query per host — the same query the evidence layer itself makes:

```bash
curl -sL "https://web.archive.org/cdx/search/cdx?url=<host>/*&output=json&fl=original,statuscode,mimetype,timestamp,digest&limit=2000"
```

Nothing is sent to the target in any of these: the archive is a third party,
and the dashboard export is a read of our own store.
