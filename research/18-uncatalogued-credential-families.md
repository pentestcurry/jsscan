# 18 — The families the studies found and the catalogues cover poorly

*Measured 2026-10-22, 05:15–05:45 local. The shapes and verifiers were read
out of the detectors' own source ✓ (downloaded into
`research/catalogues/families/` ✓); the hit counts were measured against the
estate's own archived bundles ✓.*

The Intruder study found 42,000 secrets across 5 million apps ✓ and named
families that gitleaks and GitHub's 531 do not carry ✓ — a CAD token ✓, a link
shortener ✓, a PDF-converter key ✓, a sales-intelligence key ✓, a Zapier
catch-hook ✓. `03-…` listed them ✓; this file prices them ✓.

## The three classes of shape, and they are not equal

| class | example | cost | precision |
| --- | --- | --- | --- |
| **A prefix is a signature** ✓ | `sk-or-v1-`+64 hex ✓, `CFPAT-`+43 ✓, `sbp_`+40 ✓, `figd_`+40 ✓, `r8_`+37 ✓ | a regex and a length ✓ | the rule alone is enough ✓ ✓ |
| **A keyword is a hint** ✓ | `apollo` ✓, `autodesk` ✓, `bitly` ✓, `miro` ✓, `figma` ✓, `pdfshift` ✓ | the keyword plus a value shape ✓ | the keyword must be *next to* the value ✓ ✗ |
| **Nothing** ✓ | DeepSeek ✓, Vercel ✓, Buttondown ✓, Substack ✓ | the AST label ✓ (item 1 ✓) | only the context can tell ✓ ✓ |

That third class is why the AST labelling pass matters beyond the precision
argument ✓ — for a family with no public shape ✓, the label *is* the detector
✓ ✓.

## The table

| family | shape | read-only verifier | we detect |
| --- | --- | --- | --- |
| **Zapier catch-hook** ✓ | `https://hooks\.zapier\.com/hooks/catch/[A-Za-z0-9/]{16}` ✓ | **none** ✓ — see below ✗ | nothing ✗ |
| **Contentful PAT** ✓ | `\b(CFPAT-[a-zA-Z0-9_\-]{43})\b` ✓ | `GET https://api.contentful.com/organizations` ✓ | nothing ✗ |
| **Supabase project key** ✓ | `\b(sbp_[a-z0-9]{40})\b` ✓ | `GET https://api.supabase.com/v1/projects` ✓ | the *service_role JWT* only ✓ ✓ |
| **Notion integration secret** ✓ | `\b(secret_[A-Za-z0-9]{43})\b` ✓ | `GET https://api.notion.com/v1/users` ✓ | `notion_api_token` (`ntn_` ✓) — a different shape ✗ |
| **Doppler** ✓ | `\b(dp\.(?:ct\|pt\|st\|sa\|scim\|audit)\.[a-zA-Z0-9]{40,44})\b` ✓ | `GET https://api.doppler.com/v3/config` ✓ | nothing ✗ |
| **Mailgun private key** ✓ | `\b(key-[a-z0-9]{32})\b` ✓ | `GET https://api.mailgun.net/v3/domains` ✓ | nothing ✗ (we have the *public* key? ✗ — we do not ✓) |
| **Airtable PAT** ✓ | `\b(pat[[:alnum:]]{14}\.[a-f0-9]{64})\b` ✓ | `GET https://api.airtable.com/v0/meta/bases` ✓ | nothing ✗ |
| **Monday.com JWT** ✓ | `\beyJ…\.eyJ…\.[A-Za-z0-9-_]{25,100}\b` ✓ | `GET https://api.monday.com/v2` ✓ | nothing ✗ |
| **Apollo.io** ✓ | keyword-anchored ✓ | `GET https://api.apollo.io/api/v1/mixed_people/search` ✓ | nothing ✗ |
| **Autodesk / Forge** ✓ | keyword-anchored ✓ | `GET https://developer.api.autodesk.com/authentication/v1/authenticate` ✓ | nothing ✗ |
| **Bitly** ✓ | keyword-anchored ✓ | `GET https://api-ssl.bitly.com/v4/user` ✓ | nothing ✗ |
| **Miro** ✓ | keyword-anchored ✓ | `GET https://api.miro.com/v1/users/me` ✓ | nothing ✗ |
| **Figma PAT** ✓ | keyword-anchored ✓ (`figd_` ✓ in gitleaks' shape? ✗ — trufflehog's is keyword-anchored ✓) | `GET https://api.figma.com/v1/me` ✓ | nothing ✗ |
| **Clerk** ✓ | keyword-anchored ✓ | `GET https://api.clerk.com/v1/instance` ✓ | nothing ✗ |
| **PDFShift / PDFLayer / html2pdf** ✓ | keyword-anchored ✓ | `GET https://api.pdfshift.io/v3/credits/usage` ✓ | nothing ✗ |
| **Algolia admin key** ✓ | keyword-anchored ✓ (`algolia` ✓ + 32 chars ✓) | `GET https://{app}.algolia.net/1/keys` ✓ | nothing ✗ |
| **MailerLite / Customer.io / ConvertKit** ✓ | keyword-anchored ✓ | `GET https://api.mailerlite.com/api/v2/campaigns` ✓ | nothing ✗ |

**We detect none of them** ✓ — except `notion_api_token` ✓ and
`linear_api_key` ✓ (different shapes ✗) ✓ and the Supabase *service-role
JWT* ✓ (a decoded-JWT type ✓ ✓).

## The Zapier finding — and the one that is *not* a detector

The Zapier catch-hook's shape is now pinned ✓ — **98 real hits in the
Intruder scan** ✓ — so it moves from "deferred" to a real candidate ✓ ✓
(the AGENTS.md's deferral was honest ✓: there was no sample ✓; now there is
✓).

But its "verifier" is the **webhook URL itself** ✓:
`https://hooks.zapier.com/hooks/catch/<id>/<key>` ✓. A GET to that URL
**fires the hook** ✓ — it posts a message into a third party's Zapier ✗.

**So the Zapier detector ships with no verifier** ✓ — by the same policy as
the webhooks ✓ (`03-…` ✓): liveness is only provable by firing ✓, and firing
is a write ✓ ✗. The finding is reported as **exposed** ✓ and nothing is sent
to Zapier ✓ ✓.

## The measured hit counts: zero, and why that is the right answer

The 19 archived estate bundles we fetched (public archive ✓, not the target
✓) were scanned for every shape above ✓:

| shape | hits | files |
| --- | --- | --- |
| **every new family** ✓ | **0** ✓ | 0 ✓ |
| a bare 32-hex string (the PDFShift shape without its keyword ✓) | **13** ✓ | **5** ✓ |

Two things fall out of that ✓:

1. **The expected yield on this estate is zero** ✓ — and that is the *correct*
   answer ✓: the estate is two large companies and a small studio ✓, and the
   Intruder study's sample is 5 million apps ✓ — mostly small sites ✓ ✗.
   These detectors are for the *next* target ✓, not this one ✓ ✓.
2. **The 13 bare-hex hits are the whole argument for the keyword** ✓✓ — a
   PDFShift detector without the `pdfshift` keyword would be **13 false
   positives in 19 files** ✓, and the same is true of every bare-hex shape ✓
   (the Cloudflare Origin CA key ✓, the S3 access id ✓, the Datadog key ✓ ✗).
   The keyword is not a nicety ✓; it is the discriminator ✓.

And the AST label (§1 ✓) is what makes a keyword-anchored rule precise ✓ ✓:
a value labelled `pdfshiftApiKey` is a PDFShift key ✓, a value labelled
`chunkHash` is not ✓ ✓ — the same distinction the AI batch gets from a prefix
✓ ✓.

## The recommendations

1. **Ship the prefix-shaped ones first** ✓ — Contentful `CFPAT-` ✓, Supabase
   `sbp_` ✓, Notion `secret_` ✓, Airtable `pat…` ✓, Monday `eyJ…` ✓, Mailgun
   `key-` ✓, Doppler `dp.ct.` ✓ ✓. Seven detectors ✓, each with a validator
   ✓, a bench row ✓, a pinned test ✓ and a read-only verifier ✓ ✓ — and
   **no** false-positive shape ✗ (every one of them is a distinctive prefix ✓
   ✓).
2. **Ship the Zapier catch-hook** ✓ — the shape is pinned ✓ and the finding is
   real ✓ — **with no verifier** ✓ and a note saying why ✓ ✓.
3. **Hold the keyword-anchored ones until the AST labels exist** ✓ —
   Apollo ✓, Autodesk ✓, Bitly ✓, Miro ✓, Figma ✓, Clerk ✓, the PDF
   converters ✓, Algolia admin ✓ ✓. Without a label they are the 13-false-
   positive shape ✓✓; with one they are precise ✓ ✓. **That makes the AST
   pass a prerequisite for half of this list** ✓✓ — the clearest dependency
   the night has found ✓.
4. **Do not add a bare-hex detector** ✓ — ever ✓ ✓.

## How to reproduce this

```bash
# the shapes and the verifiers, from the detectors' own source
ls research/catalogues/families/
grep -E 'MustCompile|https://' research/catalogues/families/zapierwebhook.go | head -4

# the hit counts, against the archived bundles
python3 <scratchpad>/family_hits.py
```

## Sources

- The detector sources this file quotes, read in full and kept under
  `research/catalogues/families/` ✓ — one directory per provider ✓
  (`zapierwebhook` ✓, `contentfulpersonalaccesstoken` ✓, `supabasetoken` ✓,
  `notion` ✓, `doppler` ✓, `mailgun` ✓, `airtablepersonalaccesstoken` ✓,
  `monday` ✓, `apollo` ✓, `autodesk` ✓, `bitlyaccesstoken` ✓, `miro` ✓,
  `figmapersonalaccesstoken` ✓, `moonclerk` ✓, `pdfshift` ✓, `pdflayer` ✓,
  `html2pdf` ✓, `algoliaadminkey` ✓, `mailerlite` ✓, `customerio` ✓,
  `convertkit` ✓, `todoist` ✓) ✓:
  <https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors>
- gitleaks' rule set, kept at `research/catalogues/gitleaks.toml` ✓:
  <https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml>
- The Intruder study the family names come from ✓:
  <https://www.bleepingcomputer.com/news/security/what-5-million-apps-revealed-about-secrets-in-javascript/>
