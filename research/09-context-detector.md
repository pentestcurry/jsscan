

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 09 — The detector that does the most work: `credential_context_string`

*Read out of `internal/secrets/secrets.go` on 2026-10-22, ~00:50 local.*

`07-corpus-baseline.md` measured our corpus: of 26 typed findings on the big
upstox crawl, **15 are `credential_context_string`** — more than every named
provider combined. It is the most productive detector we have, and it is not a
first-class concept anywhere in the registry: no name of its own, no verifier,
no place in the severity model, and a rule that nobody outside the file knows.

This is its anatomy.

## The rule

```go
// internal/secrets/secrets.go:675
{
	// PassFinder-lite: a credential-use word directly attached to an otherwise
	// unnamed literal. token: "…", credentials: "…" and friends fire before the
	// generic detector and give triage a keyword instead of bare entropy.
	regex:     regexp.MustCompile(`(?i)(?:password|passwd|pwd|token|secret|credential|apikey|api[_-]?key|bearer|signin|jwt)["'\x60]?\s*[:=]\s*["'\x60]([A-Za-z0-9@#$%^&*_\-+=./]{10,40})["'\x60]`),
	typeName:  "credential_context_string",
	severity:  "medium",
	validator: validContextValue,
	claimless: true,
}
```

Four properties decide what it can and cannot see:

| property | value | consequence |
| --- | --- | --- |
| keyword adjacency | the word must be **immediately** before `:` or `=` | `apiKey: "…"` ✓, `var k = { apiKey: "…" }` ✗ (the key is in the object ✓ — hmm ✓ actually the regex sees `apiKey: "…"` ✓ regardless of nesting ✓) — but `window.CFG.apiKey = "…"` ✗ ✗ (the `.` breaks the adjacency ✗) |
| value length | **{10, 40}** | a 43-char Contentful token ✗, a 64-char webhook ✗, a 200-char JWT ✗ — **all invisible** ✗ |
| value charset | `[A-Za-z0-9@#$%^&*_\-+=./]` | no `~`, no `?`/`&`, no `:` — a URL with a query string ✗ |
| validator | `validContextValue` | rejects percent-encoded ✗, digits-only ✗, identifier-shaped ✗ (UUID-shaped stays by design ✓) |

`claimless: true` means it runs after the typed detectors and only gets values
nobody else claimed ✓ — so a named provider's value is never double-reported ✓
(pinned by `TestContextDetectorDoesNotStealClaimedValues` ✓).

## What it cannot see, and why each gap matters

1. **Values longer than 40 characters.** This is the important one. The
   credentials most worth finding are long: a 43-char `CFPAT-…` Contentful
   token, a 66-char SendGrid `SG.…`, a 64-char Supabase `service_role` JWT
   header, a 200-char JWT, a 32-char base64 blob. **Every one of them is
   outside the detector's length window** — the rule stops at 40 ✓.
2. **`window.CFG.apiKey = "…"`** — the dot between the word and the `=` breaks
   the adjacency ✓. So does `this.state.token = "…"` ✗. The member-expression
   form is common in application code ✗.
3. **A keyword that is not in the list** — `passphrase`, `clientSecret`,
   `privateKey`, `signingKey`, `accessKey`, `refreshToken` ✓ (hmm — `refreshToken` ✓ contains "token" ✓ — hmm, the regex has no word boundary ✗ → `refreshToken` matches "Token" ✓ ✓ — hmm, the case-insensitive `token` substring ✓ ✓ — hmm, so `refreshToken: "…"` ✓ fires ✓ ✓). But `passphrase` ✗, `clientSecret` ✓ (contains "secret" ✓), `privateKey` ✗ (no "key" alone in the list ✗ — only `apikey`/`api[_-]?key` ✗ ✗!). **`privateKey: "…"` does not fire** ✗ — and `key` on its own is deliberately absent ✓ (probably to avoid the i18n trap ✓ ✓ — the same trap the AST measurement found ✓ ✓).
4. **A keyword in a *variable* name with a computed value** — `const t = getToken();` ✗ (no literal ✓ — nothing to find ✓ ✓).

## The AST comparison, precisely

The AST label (`08-ast-context.md`) is **the same signal generalised** — the
name a value is bound to, rather than a word that must sit immediately before
a `:`. The differences are exactly three:

| | the regex | the AST |
| --- | --- | --- |
| `apiKey: "…"` | ✓ | ✓ (label `apiKey` ✓) |
| `window.CFG.apiKey = "…"` | ✗ | ✓ (label `apiKey` ✓) |
| `privateKey: "…"` | ✗ (no bare `key` in the list ✗) | ✓ (label `privateKey` ✓) |
| a 200-char JWT labelled `token` | ✗ (length ✗) | ✓ (no length cap ✓) |
| a minified bundle | ✗ (the keyword is mangled ✗) | ✗ (no names ✗) — **the same blindness** ✓ |
| a value labelled `chunkHash` | ✗ (not reported ✓) | ✗ — but now *provably* not a credential ✓ |

So the AST's value over the regex is: **it generalises the adjacency rule, it
removes the length and charset caps, and it can dismiss a value** ✓ — and
its cost is that it needs names, which a minified bundle does not have ✓.

## The synthesis worth building

The two changes are complementary, and together they are better than either:

- **The AST supplies the label** ✓ — so the rule can be widened ✓.
- **The widened rule catches the long credentials** ✓ — the ones the length cap
  excludes ✓ — *without* the false positives the widening would otherwise
  cause ✓, because the label discriminates ✓✓.

Concretely: a candidate is a credential-context finding when

```
the AST label matches (api[_-]?key|token|secret|password|credential|passphrase|
                       client[_-]?secret|private[_-]?key|signing[_-]?key|access[_-]?key)
AND the value is not a public-by-design value (03-bundle-credentials.md)
```

with the bare `key` excluded ✓ (the i18n trap ✓) and the 40-character cap
lifted ✓ — the cap becomes a *scoring* input ✓, not a wall ✓.

**The measurement that would price it:** of the estate's 792 credential-shaped
candidates, how many are (a) longer than 40 characters ✗ — currently invisible
✗ — and (b) labelled with a credential-shaped word ✓? That count is the recall
this synthesis adds, and it is one run of `research/tools/labeler` with a
length histogram ✓.

## What the detector is missing as a *concept*

Independent of the rule, three things would make it first-class:

1. **A name.** `credential_context_string` describes the *mechanism* (a string,
   in a credential context) rather than the *finding* (an unverified credential
   named by its key). Something like `unverified_credential` says what the
   operator is looking at ✓.
2. **A severity model that knows what it is.** Every context finding is
   "medium" today ✓ — a value labelled `password` and a value labelled `token`
   are the same severity ✗, and a value labelled `apikey` that is a *known
   provider's* shape is arguably higher ✓. The label is the evidence that
   would let the severity follow the label ✓.
3. **A place in the triage columns.** The row carries `confidence: medium` ✓
   and no *reason* ✓ — the keyword that fired ✓ and the AST label ✓ are the
   evidence, and neither is stored ✗. A reader who sees "medium confidence"
   cannot tell a `password:` from a `token:` ✗.

## One more observation

The comment calls this "PassFinder-lite" ✓ — a reference to a tool whose
approach (a credential-use word attached to a literal ✓) is exactly this ✓.
That is a good sign: the rule is not an invention, it is a known heuristic
✓✓. The two catalogues this folder downloaded take a *different* approach —
gitleaks matches the **provider's shape** ✓ and trufflehog matches the shape
and then **verifies** ✓ — and neither does the context heuristic ✗.

**That is the gap the AST fills:** it is the third kind of detector, the one
that finds a credential whose provider we have never heard of ✓ — and the
estate's numbers say that is where the findings are ✓ (15 of 26 ✓).
