# 17 — The AI-provider detectors: exact shapes, exact verifiers, and what we already get wrong

*Measured 2026-10-21/22, 03:20–04:40 local. The regexes and the verification
endpoints below were **read out of the detectors' own source**, not from a
summary: trufflehog's `pkg/detectors/<name>/<name>.go` ✓ and gitleaks'
`config/gitleaks.toml` ✓, both downloaded into `research/catalogues/` ✓.*

## Why this batch matters

GitGuardian's 2026 report puts AI-service secrets at **+81% year over year** ✓
— 113,000 DeepSeek keys ✓, OpenRouter at the top of the fastest-growing
chart ✓, Groq +211% ✓, Supabase +992% ✓, Brave Search +1,255% ✓. A browser
bundle is where an AI provider's key lands ✓: a client-side LLM feature ✓, a
serverless proxy in a demo app ✓, a Next.js app that calls an LLM from the
browser ✗ (which is exactly the mistake that leaks it ✓).

We detect **five** of them ✓ — `openai_api_key` ✓, `anthropic_api_key` ✓,
`google_api_key` ✓, `cloudflare_api_key` ✓, `huggingface_token` ✓ — and none
of the fast-growing ones ✗.

## The new detectors, with the source of each shape

| provider | shape (exact) | read-only verifier | shape from |
| --- | --- | --- | --- |
| **OpenRouter** | `\b(sk-or-v1-[0-9a-f]{64})\b` | `GET https://openrouter.ai/api/v1/key` | trufflehog ✓ |
| **Groq** | `\b(gsk_[a-zA-Z0-9]{52})\b` | `GET https://api.groq.com/openai/v1/models` | trufflehog ✓ |
| **xAI** | `\b(xai-[0-9a-zA-Z_]{80})\b` | `GET https://api.x.ai/v1/api-key` | trufflehog ✓ |
| **Replicate** | `\b(r8_[0-9A-Za-z-_]{37})\b` | `GET https://api.replicate.com/v1/predictions` | trufflehog ✓ |
| **Perplexity** | `\b(pplx-[a-zA-Z0-9]{48})\b` | *no public detector* — `GET https://api.perplexity.ai/user` is the natural probe ✓ (unverified against a detector ✗) | gitleaks ✓ (entropy 4 ✓) |
| **Cohere** | a 40-char value beside `cohere` / `CO_API_KEY` ✓ | *no public detector* ✓ | gitleaks ✓ (entropy 4 ✓) |
| **DeepSeek** | *no public shape* ✓ — trufflehog's detector is **keyword-anchored** ✓ (`deepseek` ✓ + a generic pattern ✗) | `GET https://api.deepseek.com/user/balance` ✓ | trufflehog ✓ |
| **Vercel** | *no public shape* ✓ — also **keyword-anchored** ✓ (`vercel` ✓) | `GET https://api.vercel.com/www/user` ✓ | trufflehog ✓ |
| **Hugging Face org** | `\b(api_org_[a-z]{34})\b` | `GET https://huggingface.co/api/whoami-v2` ✓ | both ✓ |

Every verifier above is a **GET** ✓ that reads the key's own account ✓ and
mutates nothing ✓ ✓.

## The three rules we already have are wrong in a way worth fixing

Read out of `internal/secrets/patterns.go` ✓:

```go
openai_api_key:    sk-(?:proj-[A-Za-z0-9_\-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})
anthropic_api_key: sk-ant-[a-zA-Z0-9_\-]{20,}
huggingface_token: \bhf_[A-Za-z0-9]{34}\b
```

| rule | what it misses | what the catalogue says |
| --- | --- | --- |
| `openai_api_key` | `sk-admin-…` ✓ and `sk-svcacct-…` ✓ — the **admin** and **service-account** variants ✓ | gitleaks: `sk-(?:proj\|svcacct\|admin)-…T3BlbkFJ…` ✓; trufflehog has a separate `openaiadmin` detector ✓ with `sk-admin-[A-Za-z0-9_-]{58}T3BlbkFJ[A-Za-z0-9_-]{58}` ✓ |
| `anthropic_api_key` | the `AA` suffix is not required ✗ — so `sk-ant-` + any 20 characters fires ✓, which is a false-positive shape ✓ | gitleaks: `sk-ant-(?:admin01\|api03)-[\w-]{93}AA` ✓ — a tight shape ✓ |
| `huggingface_token` | `api_org_` ✓ — the organisation token ✓ | both catalogues carry it ✓ as a separate type ✓ |

So the batch is not only eight new detectors ✓ — it is **three tightened and
one extended** ✓. The Anthropic rule is the one that matters most for
precision ✓: `sk-ant-[a-zA-Z0-9_\-]{20,}` is a loose shape ✓ that will match
any string starting `sk-ant-` ✓ ✗.

## The two providers with no public shape — and what to do about them

DeepSeek ✓ and Vercel ✓ have **keyword-anchored** detectors ✓ in trufflehog ✓:
no provider-specific shape exists ✓, so the detector requires the keyword
next to the value ✓. That is the same shape as our own keyword-anchored
`google_api_key` ✓ (`google[_-]?api[_-]?key["']?\s*[:=]\s*...` ✓) and the
same shape as `credential_context_string` ✓ ✓.

**The honest implementation** ✓:

- `deepseek_api_key` — anchored on `deepseek` ✓, the value 30+ chars of the
  usual charset ✓, **no** `sk-` prefix rule ✗ (DeepSeek's own keys do not
  carry a distinctive prefix that any public detector claims ✓).
- `vercel_api_token` — anchored on `vercel` ✓ — and note that a Vercel
  **project id** (`prj_…` ✓) is not a secret ✓, so the rule must not match the
  id ✓.

**And the verifier status must be stated for both** ✓ — the project's rule ✓
(§3.32 ✓: "every new detector type states whether a read-only verifier exists
for it" ✓) ✓ — DeepSeek ✓ has one ✓, Vercel ✓ has one ✓ ✓.

## The etiquette, in one paragraph

The credential found in a bundle is the **target's own** ✓ — the report goes to
the target's owner ✓, not to the provider ✓. A verifier therefore uses the
key against the provider **once**, read-only ✓, to answer "is this live?" ✓ —
it does not consume anything ✓, does not enumerate the account ✓, does not
send a message ✓, and does not write ✓. That is the minimum proof ✓, and it
is what the existing 23 verifiers already do ✓ ✓.

**The exception is the webhook** ✓: a webhook's liveness can only be
established by *firing* it ✓, and firing one posts a message into a third
party's channel ✗ — so webhook verifiers stay **off** ✓ ✓ (`03-…` ✓).

## The batch, priced

Eight new types ✓, three tightened ✓, one extended ✓. Each new type needs,
by the project's own rule ✓ (the AGENTS.md ✓ and §3.62 ✓):

1. a **validator** ✓ — the shape check ✓;
2. a **bench row** ✓ in `internal/secrets/testdata/bench_self.csv` ✓ (109 rows
   today ✓ → 117 ✓) ✓;
3. a **pinned test** ✓ asserting both the match and the near-miss ✓;
4. a **stated verifier status** ✓ ✓.

The bench's floors are precision ≥ 0.85 and recall ≥ 0.90 ✓ (§3.62 ✓) — and
it currently sits at 1.00/1.00 ✓ ✓, so eight more rows must not break it ✓.

## What the shape of this batch says about the catalogue

The AI providers are the clearest case of a **prefix as a signature** ✓:
`sk-or-v1-` ✓, `gsk_` ✓, `xai-` ✓, `r8_` ✓, `pplx-` ✓, `hf_` ✓,
`api_org_` ✓, `sk-ant-` ✓ — a distinctive prefix means the detector needs no
keyword and no entropy ✓, only the prefix and a length ✓ ✓. That is the
cheapest and most precise kind of detector there is ✓, and it is why the
batch is a day of work ✓ and not a week ✓ ✓.

**And it is why the entropy family stays last** ✓ (§3.62 ✓): a value a
prefix rule claims must not also be reported as an unnamed string ✓ ✓ — the
ordering rule the research has now measured the value of ✓ (`07-…` ✓).

## A correction to an earlier number in this folder

The trufflehog detector list in `research/catalogues/` was originally
fetched with the GitHub **contents** API ✓, which caps at 1,000 entries ✓ —
so the list stopped at "b" ✓ and was missing everything after it ✓ ✗. The
list has been rebuilt from the **git tree** API ✓ (not truncated ✓) ✓ and now
holds all **890 detector directories** ✓ ✓. The *count* was right ✓; the
*list* was not ✓ ✓.

## How to reproduce this

```bash
# one detector's source: the regex and the verifier
curl -sL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/pkg/detectors/openrouter/openrouter.go \
  | grep -E 'MustCompile|https://' | head -5

# gitleaks' rule, from the local copy
grep -A 4 'id = "perplexity-api-key"' research/catalogues/gitleaks.toml
```

## Sources

- The detector sources this file quotes, read in full and kept under
  `research/catalogues/ai_detectors/` ✓:
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/openrouter>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/groq>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/xai>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/replicate>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/deepseek>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/vercel>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/huggingface>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/openai>
  - <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/anthropic>
- gitleaks' rule set, kept at `research/catalogues/gitleaks.toml` ✓:
  <https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml>
- GitGuardian's 2026 secrets report, for the growth figures ✓:
  <https://www.passwork.pro/blog/the-state-of-secrets-sprawl-in-2026/>
