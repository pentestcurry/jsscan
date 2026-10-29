# 03 — Credential families in client-side JavaScript bundles

*Research note for JS_SCANNER. Compiled 2026.*
*Scope: which credentials actually ship in browser bundles, the exact shape of each, which values are **public by design** and must never be reported, how the best tools suppress noise, and how we may verify a third party's credential without causing harm.*

---

## 0. Method and sources

Primary evidence used here:

| Source | What it gives us |
|---|---|
| [Intruder — "Secrets in your Bundle(.js)"](https://www.intruder.io/research/secrets-detection-javascript) (published 11 Dec 2025, updated 6 Jan 2026) | The only published large-scale census of secrets *specifically in JS bundles*: ~5M apps scanned, **42,000+ tokens across 334 secret types**, >100MB of raw results |
| [The Hacker News — "Why Secrets in JavaScript Bundles are Still Being Missed"](https://thehackernews.com/2026/01/why-secrets-in-javascript-bundles-are.html) (20 Jan 2026) | The Intruder write-up in digest form; same numbers |
| [BleepingComputer — "What 5 Million Apps Revealed About Secrets in JavaScript"](https://www.bleepingcomputer.com/news/security/what-5-million-apps-revealed-about-secrets-in-javascript/) (17 Feb 2026) | Corroborates the 42,000 / 334-types / 688-token figures |
| [GitGuardian — State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/) (17 Mar 2026) | 28.65M new hardcoded secrets on public GitHub in 2025 (+34% YoY); **AI-service secrets 1,275,105 (+81%)**; 113,000 leaked DeepSeek keys; 8 of the 10 fastest-growing detectors are AI services; **46% of critical secrets are missed by validation-only prioritisation** |
| [gitleaks `config/gitleaks.toml`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) | 222 rules / ~150 providers, plus the global allowlist, stopwords and per-rule allowlists |
| [trufflehog `pkg/detectors`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors) | 909 detector packages with exact regexes, keywords and verification endpoints |
| [GitHub — Supported secret scanning patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns) | 531 patterns, three categories (Generic / AI-detected / Provider), and per-pattern precision, push-protection and validity-check matrices |
| [GitHub changelog, March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/) and [June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/) | Which providers GitHub added most recently, which are push-protection-by-default, which have validity checks |
| [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) | The plugin/filter/baseline architecture, and the only ML-based filter that ships in a mainstream tool (the Gibberish Detector) |

All regexes below were read directly out of those catalogues (gitleaks `config/gitleaks.toml`, trufflehog detector sources) rather than recalled.

---

## 1. What actually ships in browser bundles

### 1.1 The headline numbers

Intruder's scan of ~5M applications produced **42,000+ tokens across 334 secret types** — and the point of the study is that these are *not* low-value test keys: "We found active, critical credentials sitting in production code" ([BleepingComputer](https://www.bleepingcomputer.com/news/security/what-5-million-apps-revealed-about-secrets-in-javascript/)).

Published per-family counts (the only per-family frequencies Intruder published — treat as lower bounds, since the authors explicitly wrote "We did not fully triage every result"):

| Family | Count | Note |
|---|---|---|
| Code repository tokens (GitHub + GitLab) | **688** | "many of which were still active and gave full access to repositories" |
| Slack webhooks | **213** | all active |
| Zapier webhooks | **98** | all active |
| Microsoft Teams webhooks | **2** | all active |
| Discord webhooks | **1** | all active |

Source: [Intruder](https://www.intruder.io/research/secrets-detection-javascript) and [The Hacker News](https://thehackernews.com/2026/01/why-secrets-in-javascript-bundles-are.html).

The families Intruder named but did not count: **CAD software APIs** (access to user data, project metadata and building designs — "including a hospital"), **Linear project-management API keys**, **link shorteners** ("ability to create new links, and read already created ones"), **email senders / newsletter management** ("extract all user emails who are signed up to active email campaigns"), **PDF converter SaaS**, and **company analytics / contact-information (sales-intelligence) platforms** ("Products that scrape LinkedIn and other sources to collate information about companies").

### 1.2 Why traditional scanners miss them

The study's mechanism is worth internalising because it dictates our architecture:

* A **non-spidering** infra scanner given `https://portal.intruder.io` fetches the HTML and never fetches `https://portal.intruder.io/assets/index-DzChsIZu.js` — so it cannot see bundle-embedded secrets at all. This is the [Nuclei GitLab PAT template](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/tokens/gitlab/gitlab-personal-token.yaml) failure mode.
* **DAST** would spider, but is expensive, needs per-app configuration, and typically ships fewer regexes than a CLI secret scanner.
* **SAST** analyses source; a secret injected at *build* time by a custom Node script (`process.env` splatting the whole environment instead of the intended `.env`) never existed in source. Intruder's GitLab case is exactly this, and it was scoped to **all private repositories of a company, including CI/CD pipeline secrets for onward AWS and SSH access**.
* The **other** case was a secret *committed to the codebase* (the Linear key) — a plain SAST miss because the app was front-end-only.

Intruder's own scan needed two extra steps beyond a regex: (a) spider JS files and skip duplicated references and known vendor libraries (jQuery); (b) **tighten the regexes**, because their first-pass Google OAuth rule `ya29.[0-9A-Za-z-\_]+` "causes a large number of false positives due to how lax it is and how JS is minified when deployed to live sites."

### 1.3 The 2026 shift: AI credentials

GitGuardian's [State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/) found AI-service secrets reached **1,275,105** in 2025, up **81% YoY**, with **113,000 leaked DeepSeek API keys**; "eight of the ten fastest-growing detectors were tied to AI services"; and **LLM infrastructure (orchestration, RAG, vector storage) leaked 5× faster than core model providers**. Claude Code-assisted commits leak at a **3.2% rate vs a 1.5% baseline** across all public GitHub commits.

For a *browser-bundle* scanner this matters twice: (1) AI-provider keys are now a first-class family (OpenAI, Anthropic, Gemini, OpenRouter, Groq, DeepSeek, Perplexity); (2) the apps that embed them are new-style front-ends — streaming/chat UIs built in Next.js/Vite — and they ship `.env` values into the client bundle more often because the developer assumed "it's just a demo key".

---

## 2. Credential families, shapes, and how plausible each is in a bundle

`bundle-plausible?` is our judgement of how often the family shows up **in a minified client-side `.js` bundle**, given the evidence above:

* **common** — appears regularly in client bundles
* **rare** — plausible but mostly server-side; worth a low-confidence tier
* **never** — should not be in a bundle at all; if seen, it is a misconfiguration worth flagging as such

`verifier?` gives a **read-only** endpoint where one exists. "none" means there is no safe way to confirm liveness without changing state or reading the owner's data — in that case the finding is reported as *exposure*, not *valid credential*.

| family | shape (exact regex-ish) | bundle-plausible? | severity | verifier? (read-only endpoint or none) | notes |
|---|---|---|---|---|---|
| **GitHub PAT (classic)** | `\bghp_[0-9A-Za-z]{36}\b` | common | critical | `GET https://api.github.com/user` (`Authorization: Bearer`) | [gitleaks `github-pat`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **GitHub fine-grained PAT** | `\bgithub_pat_\w{82}\b` | common | critical | same | [gitleaks `github-fine-grained-pat`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml); distinct permission set from `ghp_` |
| **GitHub OAuth / refresh / app tokens** | `\bgho_[0-9a-zA-Z]{36}\b`, `\bghr_[0-9a-zA-Z]{36}\b`, `\b(?:ghu\|ghs)_[0-9a-zA-Z]{36}\b` | common | critical | same | [gitleaks `github-oauth` / `github-refresh-token` / `github-app-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **GitLab PAT** | `\bglpat-[\w-]{20}\b` | common | critical | `GET https://gitlab.com/api/v4/user` (`PRIVATE-TOKEN` header) | Intruder's headline case: scoped to all private repos incl. CI/CD secrets for AWS+SSH ([Intruder](https://www.intruder.io/research/secrets-detection-javascript)) |
| **GitLab routable PAT** | `\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b` | common | critical | same | [gitleaks `gitlab-pat-routable`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **GitLab CI / runner / deploy tokens** | `glrt-`, `glcbt-`, `glptt-`, `gldt-`, `glffct-`, `glft-`, `glimt-`, `glagent-`, `gloas-` + 20–64 | rare | high | none | [gitleaks gitlab-* rules](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml); GitHub added all of these in [June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/) |
| **Slack incoming webhook** | `https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{23,25}` | **common** (213 in Intruder's scan) | medium | **none safe** — confirming liveness requires POSTing a message | [trufflehog `slackwebhook`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/slackwebhook/slackwebhook.go); [gitleaks `slack-webhook-url`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Slack workflow / trigger webhook** | `https://hooks\.slack\.com/workflows/T[A-Z0-9]+/A[A-Z0-9]+/[0-9]{17,19}/[A-Za-z0-9]{23,25}` | rare | medium | none safe | [trufflehog `slackwebhook`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/slackwebhook/slackwebhook.go) |
| **Slack bot / user / workspace token** | `\bxox[bp]?-?[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*\b` | common | critical | `POST https://slack.com/api/auth.test` (read-only) | [trufflehog `slack`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/slack/slack.go) |
| **Slack app-level token** | `\bxapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+` | common | critical | `POST https://slack.com/api/auth.test` | [gitleaks `slack-app-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Slack config access / refresh token** | `xoxe.xox[bp]-\d-[A-Z0-9]{163,166}`, `xoxe-\d-[A-Z0-9]{146}` | rare | high | none | [gitleaks slack-config rules](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Discord webhook URL** | `https://discord\.com/api/webhooks/[0-9]{18,19}/[0-9a-zA-Z-]{68}` | common (1 in Intruder's scan) | medium | **none safe** — POST creates a message | [trufflehog `discordwebhook`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/discordwebhook/discordwebhook.go) |
| **Discord bot token** | `\b[0-9]{17}\.[A-Za-z0-9_-]{24}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b` | common | critical | `GET https://discord.com/api/v8/users/@me` | [trufflehog `discordbottoken`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/discordbottoken/discordbottoken.go) |
| **Microsoft Teams webhook** | `https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}` | common (2 in Intruder's scan) | medium | **none safe** | [gitleaks `microsoft-teams-webhook`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Zapier catch hook** | `https://hooks\.zapier\.com/hooks/catch/[A-Za-z0-9/]{16}` | **common** (98 in Intruder's scan) | high | **none safe** — trufflehog POSTs an empty body to the hook, which *fires the Zap* | [trufflehog `zapierwebhook`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/zapierwebhook/zapierwebhook.go) — **not in gitleaks or GitHub's list** |
| **Linear API key** | `\blin_api_[0-9A-Za-z]{40}\b` | **common** (Intruder's named example) | critical | `POST https://api.linear.app/graphql` with a read-only query | [gitleaks `linear-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `linearapi`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/linearapi/linearapi.go) |
| **Linear client secret** | 32 lowercase hex adjacent to `linear` | rare | critical | none | [gitleaks `linear-client-secret`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Notion integration token (new)** | `\bntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3}\b` | common | critical | `GET https://api.notion.com/v1/users` | [gitleaks `notion-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Notion internal integration secret** | `\bsecret_[A-Za-z0-9]{43}\b` | common | critical | same | [trufflehog `notion`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/notion/notion.go) — different shape from `ntn_`; easy to miss |
| **Atlassian API token** | `\bATATT3[A-Za-z0-9_\-=]{150,200}\b` | rare | critical | none | [gitleaks `atlassian-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **OpenAI API key** | `\bsk-(?:proj\|svcacct\|admin)-[A-Za-z0-9_-]{58,74}T3BlbkFJ[A-Za-z0-9_-]{58,74}\b`, `\bsk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}\b` | common | critical | `GET https://api.openai.com/v1/models` | [gitleaks `openai-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `openai`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/openai/openai.go) |
| **Anthropic API key** | `\bsk-ant-(?:admin01\|api03)-[\w-]{93}AA\b` | common | critical | `GET https://api.anthropic.com/v1/models` | [gitleaks `anthropic-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `anthropic`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/anthropic/anthropic.go) |
| **OpenRouter API key** | `\bsk-or-v1-[0-9a-f]{64}\b` | common | high | `GET https://openrouter.ai/api/v1/key` | [trufflehog `openrouter`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/openrouter/openrouter.go) — **not in gitleaks**; GitHub added `openrouter_api_key` to push-protection-by-default in [June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/) |
| **Groq API key** | `\bgsk_[a-zA-Z0-9]{52}\b` | common | high | `GET https://api.groq.com/openai/v1/models` | [trufflehog `groq`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/groq/groq.go) — **not in gitleaks** |
| **DeepSeek API key** | `\bsk-[a-z0-9]{32}\b` | common | high | `GET https://api.deepseek.com/user/balance` | [trufflehog `deepseek`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/deepseek/deepseek.go); 113,000 leaked in 2025 per [GitGuardian](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/) |
| **Google Gemini API key** | `\bAIzaSy[A-Za-z0-9_-]{33}\b` | common | high | `GET https://generativelanguage.googleapis.com/v1/models` | [trufflehog `googlegemini`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/googlegemini/googlegemini.go). **Note:** `AIza…` is *also* the Firebase web key shape — see §3 |
| **HuggingFace access token** | `\bhf_[a-zA-Z0-9]{34}\b` | common | medium | `GET https://huggingface.co/api/whoami-v2` | [trufflehog `huggingface`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/huggingface/huggingface.go) |
| **Perplexity API key** | `\bpplx-[a-zA-Z0-9]{48}\b` | rare | high | none | [gitleaks `perplexity-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Replicate API token** | `\br8_[0-9A-Za-z-_]{37}\b` | rare | medium | `GET https://api.replicate.com/v1/predictions` | [trufflehog `replicate`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/replicate/replicate.go) |
| **AWS access key ID** | `\b(?:A3T[A-Z0-9]\|AKIA\|ASIA\|ABIA\|ACCA)[A-Z2-7]{16}\b` | common | critical | `GET https://sts.amazonaws.com/?Action=GetCallerIdentity` (read-only, no cost) | [gitleaks `aws-access-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) — the ID alone is not secret, but it is the username of the pair |
| **AWS secret access key** | 40-char base64ish, paired with the ID above | common | critical | as above | no prefix of its own; must be paired with the ID |
| **Google API key (non-Firebase)** | `\bAIza[\w-]{35}\b` | common | high | `GET https://translation.googleapis.com/language/translate/v2/languages?key=<key>` (read-only, consumes quota) | [gitleaks `gcp-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) — the same shape as a Firebase key, see §3 |
| **Google OAuth client secret** | `\bGOCSPX-[A-Za-z0-9_-]{28}\b` | rare | high | `POST https://oauth2.googleapis.com/token` (exchange, non-mutating) | Client **ID** (`…apps.googleusercontent.com`) is public by design — see §3 |
| **Azure AD client secret** | `(?:^|[\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})` | rare | critical | `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` | [gitleaks `azure-ad-client-secret`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Azure Storage connection string** | `DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{86,}` | rare | critical | **none** — checking it means listing a container | [trufflehog `azure_storage`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/azure_storage) |
| **Cloudflare Origin CA key** | `\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b` | rare | high | none | [gitleaks `cloudflare-origin-ca-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Cloudflare API token / global key** | 40-char token near `cloudflare`; global key `[a-f0-9]{37}` | common | critical | `GET https://api.cloudflare.com/client/v4/user/tokens/verify` | [gitleaks `cloudflare-api-key` / `cloudflare-global-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml); GitHub moved all three to push-protection-by-default in [June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/) |
| **Stripe secret key** | `\b(?:sk\|rk)_(?:live\|test\|prod)_[a-zA-Z0-9]{10,99}\b` | common | critical | `GET https://api.stripe.com/v1/charges` | [gitleaks `stripe-access-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `stripe`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/stripe/stripe.go). `pk_…` is **public by design** — see §3 |
| **Square access token / app secret** | `\bEAAA[a-zA-Z0-9\-_+=]{60}\b`; `(?:sandbox-)?sq0c[a-z]{2}-[A-Za-z0-9_-]{40,50}`; `(?:sandbox-)?sq0i[a-z]{2}-[A-Za-z0-9_-]{22,43}` | common | high / public | `GET https://connect.squareup.com/v2/merchants` | [trufflehog `square` / `squareapp`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/squareapp/squareapp.go) — the `sq0i…` **application id** is public |
| **Shopify access token** | `\bshp(?:at\|ca\|pa\|ss)_[a-fA-F0-9]{32}\b` | common | critical | `GET https://{shop}.myshopify.com/admin/api/...` | [gitleaks shopify-* rules](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **SendGrid API key** | `\bSG\.[\w-]{20,24}\.[\w-]{39,50}\b` | common | critical | `GET https://api.sendgrid.com/v3/scopes` | [gitleaks `sendgrid-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `sendgrid`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/sendgrid/sendgrid.go) |
| **Mailchimp API key** | `\b[0-9a-f]{32}-us[0-9]{1,2}\b` | common | high | `GET https://{dc}.api.mailchimp.com/3.0/` | [gitleaks `mailchimp-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `mailchimp`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/mailchimp/mailchimp.go) |
| **Mailgun private API token** | `\bkey-[a-z0-9]{32}\b`; legacy `[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}` | common | high | `GET https://api.mailgun.net/v3/domains` | [gitleaks `mailgun-private-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml). `pubkey-…` is **public** — see §3 |
| **Twilio API key (SK)** | `\bSK[0-9a-fA-F]{32}\b` | common | high | `GET https://verify.twilio.com/v2/Services` | [gitleaks `twilio-api-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Twilio Account SID (AC)** | `\bAC[0-9a-f]{32}\b` | common | **identifier — not a secret** | n/a | Twilio: "the Account SID, which acts as a username, and the Auth Token which acts as a password" ([Twilio Help](https://help.twilio.com/articles/223136027)) — see §3 |
| **Twilio Auth Token** | 32-char hex, paired with the SID | common | critical | `GET https://verify.twilio.com/v2/Services` (Basic auth) | [trufflehog `twilio`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/twilio/twilio.go) |
| **Brevo / Sendinblue API key** | `\bxkeysib-[a-f0-9]{64}-[a-z0-9]{16}\b` | common | high | `GET https://api.brevo.com/v3/account` | [gitleaks `sendinblue-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `sendinbluev2`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/sendinbluev2) |
| **Resend API key** | `\bre_[A-Za-z0-9]{36}\b` | common | high | `GET https://api.resend.com/domains` | [trufflehog `resend`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/resend) |
| **Sentry auth token** | `\bsntrys_eyJ[a-zA-Z0-9=_+/]{197}\b`; `\bsntryu_[a-f0-9]{64}\b` | common | critical | `GET https://sentry.io/api/0/auth/validate` | [gitleaks `sentry-org-token` / `sentry-user-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml). The **DSN** is public — see §3 |
| **Postman API token** | `\bPMAK-[a-zA-Z-0-9]{59}\b` | common | high | `GET https://api.getpostman.com/collections` | [gitleaks `postman-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `postman`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/postman/postman.go) |
| **npm access token** | `\bnpm_[a-z0-9]{36}\b` (v2); UUID form for legacy | common | critical | `GET https://registry.npmjs.org/-/user/org.couchdb.user:<user>` | [gitleaks `npm-access-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), [trufflehog `npmtokenv2`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/npmtokenv2) |
| **Supabase secret key (new)** | `\bsb_secret_[A-Za-z0-9_-]{20,}\b` | common | critical | `GET https://<ref>.supabase.co/rest/v1/` with `apikey: <key>` and a browser `User-Agent` → **401 means it is a secret key** (Supabase blocks secrets in browsers) | [Supabase docs](https://supabase.com/docs/guides/getting-started/api-keys); GitHub added `supabase_secret_key` in [March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/) |
| **Supabase legacy `service_role` JWT** | `eyJ…` JWT whose payload contains `"role":"service_role"` | common | critical | same as above | Legacy key, deprecated end of 2026 per [Supabase](https://supabase.com/docs/guides/getting-started/migrating-to-new-api-keys) — **the generic `eyJ…` JWT rule cannot tell it from a publishable anon key** |
| **Supabase publishable key** | `\bsbp_[a-z0-9]{40}\b`, `\bsb_publishable_[A-Za-z0-9_-]{20,}\b`, legacy anon JWT | common | **public by design** | n/a | [trufflehog `supabasetoken`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/supabasetoken/supabasetoken.go), [Supabase docs](https://supabase.com/docs/guides/getting-started/api-keys) — see §3 |
| **Clerk secret key** | `\bsk_(?:live\|test)_[A-Za-z0-9_-]{20,}\b` | common | critical | `GET https://api.clerk.com/v1/users` | [Clerk docs](https://clerk.com/docs/guides/development/deployment/production) — **in no public catalogue**; `pk_test_`/`pk_live_` is public |
| **Contentful delivery API token** | `\bCFPAT-[a-zA-Z0-9_-]{43}\b` | common | high | `GET https://api.contentful.com/organizations` | [trufflehog `contentfulpersonalaccesstoken`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/contentfulpersonalaccesstoken/contentfulpersonalaccesstoken.go) |
| **Figma personal access token** | `\bfigd_[A-Za-z0-9_-]{40}\b` | common | high | `GET https://api.figma.com/v1/me` (`X-Figma-Token`) | [trufflehog `figmapersonalaccesstoken`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/figmapersonalaccesstoken/figmapersonalaccesstoken.go) — Figma returns **403** for every auth failure, so 403 = invalid, 200 = valid |
| **Miro REST API token** | 27-char `[0-9a-zA-Z]` adjacent to `miro` | common | high | `GET https://api.miro.com/v1/users/me` | [trufflehog `miro`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/miro/miro.go) |
| **Algolia API key** | `\b[a-zA-Z0-9]{32}\b` adjacent to `algolia`/`appId`/`apiKey` | common | **admin = critical; search-only = public** | `GET https://{appId}.algolia.net/1/indexes` (admin-only op; search-only key ⇒ 403) | [trufflehog `algoliaadminkey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/algoliaadminkey/algoliaadminkey.go) — the format is identical for admin and search-only; only the ACL differs ([Algolia](https://www.algolia.com/doc/guides/security/api-keys)) |
| **Cloudinary API secret** | `cloudinary://[0-9]{15}:[A-Za-z0-9_-]{27}@<cloud>`; secret alone 27-char adjacent to `cloudinary` | common | high | `GET https://api.cloudinary.com/v1_1/{cloud}/usage` | [trufflehog `cloudinary`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/cloudinary/cloudinary.go) — the numeric **API key** is public |
| **Apollo.io API key** | 22-char `[a-zA-Z0-9]` adjacent to `apollo` | common | high | `POST https://api.apollo.io/api/v1/mixed_people/search` (read-only query, consumes a credit) | [trufflehog `apollo`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/apollo/apollo.go) — Intruder's "sales intelligence" family |
| **Bitly access token** | 40-char `[a-zA-Z0-9-]` adjacent to `bitly` | common | high | `GET https://api-ssl.bitly.com/v4/user` | [trufflehog `bitlyaccesstoken`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/bitlyaccesstoken/bitlyaccesstoken.go) — Intruder's "link shortener" family |
| **Autodesk / Forge (CAD) token** | 32-char `[0-9A-Za-z]` adjacent to `autodesk` (id); 16-char secret | rare | critical | `POST https://developer.api.autodesk.com/authentication/v1/authenticate` | [trufflehog `autodesk`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/autodesk/autodesk.go) — Intruder's "CAD software API" family (building designs, incl. a hospital) |
| **PDF-converter SaaS keys** | PDFShift `[0-9a-f]{32}`; PDFLayer `[a-z0-9]{32}`; html2pdf `[a-zA-Z0-9]{64}` | common | medium | `GET https://api.pdfshift.io/v3/credits/usage`; `GET https://api.pdflayer.com/api/credits` | [trufflehog `pdfshift` / `pdflayer` / `html2pdf`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors) — Intruder's "PDF Convertors" family |
| **Airtable personal access token** | `\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b` | common | high | `GET https://api.airtable.com/v0/meta/bases` | [gitleaks `airtable-personnal-access-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Storyblok management token** | `[0-9A-Za-z]{22}tt` adjacent to `storyblok` | common | high | `GET https://api.storyblok.com/v1/cdn/spaces/me/?token=<t>` | [trufflehog `storyblok`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/storyblok/storyblok.go) |
| **Sanity auth token** | `\bsk[A-Za-z0-9]{79}\b` adjacent to `sanity` | rare | high | `GET https://api.sanity.io/vX/access/permissions/me` | [trufflehog `sanity`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/sanity/sanity.go) |
| **Lark / Feishu app secret** | `\bcli_[a-z0-9A-Z]{16}\b` + 32-char secret adjacent to `lark`/`larksuite` | rare | critical | `POST https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal` | [trufflehog `larksuiteapikey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/larksuiteapikey/larksuiteapikey.go); GitHub added Lark detectors in [March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/) |
| **Bitbucket app password** | `ATBB[A-Za-z0-9_=.-]+` (paired with a username) | rare | critical | `GET https://api.bitbucket.org/2.0/user` | [trufflehog `bitbucketapppassword`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/bitbucketapppassword/bitbucketapppassword.go) |
| **Sourcegraph Cody token** | `\bslk_[a-f0-9]{64}\b` | rare | high | `GET https://cody-gateway.sourcegraph.com/v1/limits` | [trufflehog `sourcegraphcody`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/sourcegraphcody/sourcegraphcody.go) |
| **Vercel token** | 24-char `[a-zA-Z0-9]` adjacent to `vercel` | rare | high | `GET https://api.vercel.com/www/user` | [trufflehog `vercel`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/vercel/vercel.go); GitHub added six Vercel token types in [March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/) |
| **PostHog personal API key** | `\bphx_[a-zA-Z0-9_]{43,48}\b` | rare | high | `GET https://app.posthog.com/api/event/?personal_api_key=<k>` | [trufflehog `posthog`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/posthog/posthog.go) — the `phc_` **project key** is public |
| **Segment source write key** | `\b[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}\b` adjacent to `segment` | common | **public by design** | n/a | [trufflehog `segmentapikey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/segmentapikey/segmentapikey.go) — see §3 |
| **Mixpanel token** | `\b[a-zA-Z0-9-]{32}\b` adjacent to `mixpanel` | common | **public by design** | n/a | [trufflehog `mixpanel`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/mixpanel/mixpanel.go) — see §3 |
| **Amplitude API key** | `\b[0-9a-f]{32}\b` adjacent to `amplitude` | common | **public by design** | n/a | [trufflehog `amplitudeapikey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/amplitudeapikey/amplitudeapikey.go) — see §3 |
| **New Relic browser key** | `\bNRBR-[0-9a-f]{19}\b` | common | **public by design** | n/a | [trufflehog `newrelicbrowserkey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/newrelicbrowserkey/newrelicbrowserkey.go) — `NRAK-…` (user key) *is* secret |
| **Pusher app id / key** | app id `\b[0-9]{7}\b`; key `\b[a-z0-9]{20}\b` adjacent to `pusher`/`key` | common | **public by design** (app id + key) | n/a | [trufflehog `pusherchannelkey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/pusherchannelkey/pusherchannelkey.go) — the *cluster secret* is the credential |
| **Google Analytics 4 measurement ID** | `\bG-[A-Z0-9]{8,10}\b` | common | **public by design** | n/a | Public measurement identifier (GA4 `measurement_id`); see §3 |
| **Firebase web config (apiKey, authDomain, databaseURL, projectId, appId, storageBucket, messagingSenderId)** | `databaseURL: "https://<project>-default-rtdb.<region>.firebasedatabase.app"`, `projectId: "<id>"`, `messagingSenderId: "<id>"` | common | **public by design** (except the legacy FCM server key) | n/a | Firebase: API keys "only *identify* your Firebase project" and "do *not* need to be treated as secrets, and it's safe to include them in your code" ([Firebase docs](https://firebase.google.com/docs/projects/api-keys)) — see §3 |
| **Firebase Cloud Messaging legacy server key** | `AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}` | rare | high | none safe | Legacy FCM server key allows sending push to *all* devices of the project; deprecated in favour of FCM v1 credentials |
| **Discord client id** | `\b[0-9]{18}\b` adjacent to `discord` | common | **public identifier** | n/a | [gitleaks `discord-client-id`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) — see §3 |
| **generic Bearer token** | `Authorization: Bearer <token>` | common | varies | none generic | GitHub rates `http_bearer_authentication_header` **Medium** precision ([GitHub docs](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns)) |
| **generic JWT** | `\bey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9/_-]{17,}\.[a-zA-Z0-9/_-]{10,}\b` | common | varies | none generic | [gitleaks `jwt`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml); GitHub rates bearer/basic headers Medium, connection strings and private keys High |
| **DB connection string with password** | `(postgres\|mysql\|mongodb(\+srv)?)://[^:]+:[^@]+@[^/\s]+` | common | critical | none generic | GitHub rates `postgres_connection_string` / `mysql_connection_url` / `mongodb_connection_string` **High** precision |
| **high-entropy string** | Shannon entropy ≥ threshold over base64/hex-ish runs | rare in bundles | low | none | Bundle minification produces enormous volumes of high-entropy strings; treat as low-confidence noise |

---

## 3. Public by design — never report as a secret

This is the half of the problem that decides whether a scanner is usable. Intruder's own scan had to throw away a Google OAuth rule because "it causes a large number of false positives due to how lax it is" — a regex for a *public* identifier.

### 3.1 The explicit list

| Value | Shape | Why it is public | Source |
|---|---|---|---|
| **Stripe publishable key** | `pk_live_…` / `pk_test_…` | Stripe's own table: "Publishable API key `pk_…` — **Safe to expose: Yes** … It can identify your account and create tokens or PaymentMethods … but it can't perform sensitive operations such as creating charges or reading account data. You can include it in front-end code." | [Stripe — API keys](https://docs.stripe.com/keys) |
| **Firebase web API key** | `AIza…` (the `apiKey` field of the web config) | "**Public by design**: API keys for Firebase services only *identify* your Firebase project and app to those services. *Authorization* is handled through Google Cloud IAM permissions, Firebase Security Rules, and Firebase App Check … *do not* need to be treated as secrets, and it's safe to include them in your code or configuration files." | [Firebase — API keys](https://firebase.google.com/docs/projects/api-keys) |
| **Firebase config identifiers** | `projectId`, `appId`, `authDomain`, `databaseURL`, `storageBucket`, `messagingSenderId` | Same page: authorisation is enforced by Security Rules and App Check, not by hiding the key | [Firebase — API keys](https://firebase.google.com/docs/projects/api-keys) |
| **Sentry DSN** | `https://<publickey>@<host>/<projectId>` | "**DSNs are safe to keep public** because they only allow submission of new events and related event data; they do not allow read access to any information." | [Sentry — DSN explainer](https://docs.sentry.io/concepts/key-terms/dsn-explainer/) |
| **Supabase publishable / anon key** | `sb_publishable_…`, `sbp_…`, legacy anon JWT | "Safe to expose online: web page, mobile or desktop app, GitHub actions, CLIs, source code." | [Supabase — API keys](https://supabase.com/docs/guides/getting-started/api-keys) |
| **Clerk publishable key** | `pk_test_…` / `pk_live_…` | Clerk's publishable key is passed to `<ClerkProvider>` in the frontend; only the `sk_` secret key reaches the Backend API | [Clerk — Production deployment](https://clerk.com/docs/guides/development/deployment/production) |
| **Algolia search-only API key** | 32-char, identical format to an admin key | "Algolia provides a search-only API key that lets you search your data. It works on all your Algolia application indices and is **safe to use in your production frontend code**." | [Algolia — API keys](https://www.algolia.com/doc/guides/security/api-keys) |
| **Mapbox public token** | `pk.…` | Public token, meant for the browser; `sk.…` is the secret | [gitleaks `mapbox-api-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Google OAuth client ID** | `<digits>-<hash>.apps.googleusercontent.com` | A client ID is a public identifier; the *secret* is the confidential half | [Google — Get your Google API client ID](https://developers.google.com/identity/oauth2/web/guides/get-google-api-clientid) |
| **AWS client ID / access key ID without its secret** | `AKIA…` alone | The access key *ID* is the username; only the paired 40-char secret access key authenticates. An ID alone is not a credential | [gitleaks `aws-access-token`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Twilio Account SID** | `AC` + 32 hex | "Twilio uses two credentials … The Account SID, which acts as a **username**, and the Auth Token which acts as a **password**." | [Twilio Help Center](https://help.twilio.com/articles/223136027) |
| **Square application ID** | `sq0idp-…`, `sq0csp-…` | `sq0idp-` is the application id; `sq0csp-` is the client secret | [trufflehog `squareapp`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/squareapp/squareapp.go) |
| **Discord client ID** | 18 digits | Public OAuth client identifier | [gitleaks `discord-client-id`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **Segment source write key** | `<43>.<43>` | Designed to be embedded in the browser | [trufflehog `segmentapikey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/segmentapikey/segmentapikey.go) |
| **Mixpanel token / project ID** | 32-char token, 30–40 char project id | Client-side analytics identifiers | [trufflehog `mixpanel`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/mixpanel/mixpanel.go) |
| **Amplitude API key** | 32-hex | Client-side analytics key | [trufflehog `amplitudeapikey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/amplitudeapikey/amplitudeapikey.go) |
| **GA4 measurement ID** | `G-XXXXXXXXXX` | Public web measurement identifier (`measurement_id` in the GA4 `gtag` snippet) | [Google Analytics — GA4 measurement ID](https://developers.google.com/analytics/devguides/collection/ga4) |
| **PostHog project key** | `phc_…` | Client-side ingestion key (contrast: `phx_` personal API key) | [trufflehog `posthog`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/posthog/posthog.go) |
| **New Relic browser key** | `NRBR-…` | Browser ingest key (contrast: `NRAK-…` user key) | [trufflehog `newrelicbrowserkey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/newrelicbrowserkey/newrelicbrowserkey.go) |
| **Pusher app id + key** | 7-digit id, 20-char key | Client-side realtime credentials; the *cluster secret* is the credential | [trufflehog `pusherchannelkey`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/pusherchannelkey/pusherchannelkey.go) |
| **Mailgun public validation key** | `pubkey-…` | Public half of the signing pair | [gitleaks `mailgun-pub-key`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) |
| **S3 bucket name** | `my-bucket-name` | A name, not a credential; `s3.amazonaws.com` in a URL is not a leak | [AWS — bucket naming](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html) |
| **OAuth client ID (any provider)** | `apps.googleusercontent.com`, `GOCSPX-` is the *secret* half | Public clients (browser/mobile) cannot hold secrets; the ID is an identifier | [Google — Get your Google API client ID](https://developers.google.com/identity/oauth2/web/guides/get-google-api-clientid) |

### 3.2 How each of our types can be confused with them

This is the part that has to be engineered, not just documented. The dangerous collisions:

* **`google_api_key` (`AIza` + 35) vs Firebase.** Both are `AIza…`. The *only* way to tell a Firebase browser key from a general Google API key is out-of-band: the Firebase key appears inside a `firebaseConfig` object next to `projectId`/`appId`/`databaseURL`, and Firebase's own rules say such a key "does not need to be treated as secret". A bare `AIza…` in a bundle is therefore **low severity by default** and should be escalated only if the key is *not* adjacent to Firebase config markers, or if a probe shows it is unrestricted (i.e. it is not limited to Firebase-related APIs). gitleaks' response to this exact problem is instructive: its `gcp-api-key` rule carries a **hard-coded allowlist of 15 known-public Firebase/Google sample keys** — a blunt but effective public-list approach.
* **`jwt` vs Supabase `anon` / `service_role`.** A generic `eyJ…` JWT rule cannot distinguish a *publishable* anon key from a *secret* `service_role` key; the difference is entirely in the decoded payload (`"role":"anon"` vs `"role":"service_role"`). Since Supabase is deprecating anon/service_role by end of 2026 in favour of `sb_publishable_`/`sb_secret_`, a decoder that inspects the JWT payload's `role` claim is the only reliable discriminator.
* **`stripe_secret_key` vs `stripe_publishable_key`.** `sk_`/`rk_` vs `pk_` — one prefix letter apart. A detector that allows `sk` but is sloppy about the boundary will match `pk`.
* **`sentry_dsn` vs `sentry_auth_token`.** A DSN URL (`https://key@host/project`) and an auth token (`sntrys_…`, `sntryu_…`) both appear in the same bundle and in the same SDK config; the DSN is explicitly public, the token is not.
* **`twilio_account_sid` vs `twilio_auth_token`.** `AC` + 32 hex is a username; the 32-hex auth token has *no* prefix and is trivially confused with a SHA-256 hash. Reporting `AC…` is a pure false positive.
* **`generic api_key` vs every published identifier.** gitleaks' `generic-api-key` rule is the single largest FP generator in any catalogue; its own allowlist is a ~1,000-word English stopword list plus a regex that whitelists anything matching `key_id`, `api_id`, `public_token`, `key_name`, `bucket_key`, `csrf_token`, `api_endpoint`, `UserSecretsId`, `issuerkeyhash` and friends. That is what a good generic rule costs.
* **`cloudinary` API key vs secret.** The 15-digit API key is public; only the 27-char secret is a credential. Both live in the same `cloudinary://` URL.
* **`sentry_dsn` vs Firebase `databaseURL`.** Both are "URLs with an embedded identifier" and both will trip a naive `credential_in_url` rule.
* **`bearer_token` / `auth_token`.** `Authorization: Bearer eyJ…` is ubiquitous in SPAs and is *usually* a session token for the current user, not a reusable credential. GitHub rates `http_bearer_authentication_header` **Medium** precision for exactly this reason.
* **`AIza` vs `GOCSPX-` vs `sk-ant-` vs `sk-proj-` vs `sk-or-v1-`.** Every modern AI provider uses `sk`-ish prefixes; `sk-proj-…T3BlbkFJ…` (OpenAI) and `sk-or-v1-…` (OpenRouter) and `sk-ant-…` (Anthropic) and `sk-[a-z0-9]{32}` (DeepSeek) all begin `sk-`. A single "OpenAI-shaped" rule with a loose `sk-[A-Za-z0-9]{20,}` will match all four.

---

## 4. The false-positive discipline

### 4.1 gitleaks: allowlist-first, with stopwords

gitleaks' [default config](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) layers four kinds of suppression:

1. **Global path allowlist** — `node_modules`, `vendor/`, lock files (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), `.git`, minified vendor libs (`(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js(?:\.map)?$`), binary/asset extensions, `go.mod`/`go.sum`. Note the direct relevance to us: **gitleaks explicitly excludes minified JS libraries from scanning** — the same reason Intruder removed jQuery from its scan set.
2. **Global regex allowlist** — shapes that are never secrets: `^(?i:true|false|null)$`, single repeated characters, `^\$(?:\d+|{\d+})$`, `^\${(?:[A-Z_]+|[a-z_]+)}$`, `^\{\{[ \t]*[\w ().|]+[ \t]*}}$`, and — critically — `^\$\{\{[ \t]*(?:(?:env|github|secrets|vars)(?:\.[A-Za-z]\w+)+[\w "'&./=|]*)[ \t]*}}$`, i.e. **GitHub Actions `${{ secrets.X }}` / `${{ env.X }}` interpolations**.
3. **Global stopwords** — a tiny list (`014df517-39d1-4453-b7b3-9930c563627c`, `abcdefghijklmnopqrstuvwxyz`).
4. **Per-rule allowlists** — the workhorses:
   * `gcp-api-key` carries a list of **15 known-public Google/Firebase API keys** to suppress.
   * `generic-api-key` carries a ~1,000-entry English **stopword list** ("admin", "apollo", "art", "assets", "auth", "banner", "bootstrap", "cache", "captcha", …) and a second regex list that whitelists **"id, not secret"** patterns: `access_id`, `api_id`, `api_name`, `credentials_id`, `public_token`, `key_name`, `key_size`, `csrf_token`, `secret_length`, `UserSecretsId`, `issuerkeyhash`, `bucket_key`, and so on. This is the single most valuable trick in the whole catalogue for us: it kills the "identifier" false positives at the source.
   * `aws-access-token` allowlists `.+EXAMPLE$`.
   * `curl-auth-user` allowlists `changeit` / `changeme` / `password` / `test` / `token` / `xxxx` / `<...>` placeholders / `$VAR` / `{{ var }}`.

**Lesson for us:** the allowlist is not an afterthought; in gitleaks it is roughly the same size as the rule set. The "id-not-secret" regex list in `generic-api-key` is the single highest-leverage artefact for a bundle scanner, because minified bundles contain an enormous number of identifiers.

### 4.2 trufflehog: verification-first, plus a word-list FP filter

trufflehog takes the opposite approach: instead of trying to suppress FPs lexically, it **proves the credential is live** before reporting. From [How TruffleHog Verifies Secrets](https://trufflesecurity.com/blog/how-trufflehog-verifies-secrets):

> "The goal is to keep verification stateless. We don't alter data, we don't create new resources that cost users' money; we simply check that the credential can authenticate (or not) and move on."

> "Secret verification is programmatically checking that a credential can be used to authenticate to the issuing service."

It also maintains a layered FP filter, implemented in [`pkg/detectors/falsepositives.go`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/falsepositives.go):

* `DefaultFalsePositives` — exact/substring terms: `example`, `xxxxxx`, `aaaaaa`, `abcde`, `00000`, `sample`, `*****`.
* Four **embedded word lists** matched with an Aho-Corasick trie: `fp_badlist.txt`, `fp_words.txt`, `fp_programmingbooks.txt`, `fp_uuids.txt`. `fp_words.txt` is a list of ~280 common English words (the "1000 most common words" style list); `fp_uuids.txt` is matched separately and also used to reject UUID-shaped findings outright.
* `IsKnownFalsePositive(match, falsePositives, wordCheck)` does three checks: exact match, **substring contains**, and wordlist match.
* `FilterResultsWithEntropy(ctx, results, entropy)` drops **unverified** findings whose Shannon entropy is below the threshold — but **never** drops a verified one.

The architecture rule we should copy: **entropy is a filter for unverified candidates; verification is what makes a finding real.** Note the corollary — trufflehog's `zapierwebhook` detector verifies by POSTing to the hook, which *fires the Zap*. That is a state-changing verification and, per §6, is exactly the kind of behaviour we must not copy.

### 4.3 GitHub: precision tiers, push-protection defaults, and the AI-detected tier

GitHub's [supported-patterns page](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns) documents three categories and a per-pattern precision estimate:

| Category | Detection approach | Example | Push protection | Validity check |
|---|---|---|---|---|
| **Generic** | Regex-based | `rsa_private_key` | configurable | not supported |
| **AI-detected** | **AI-based** | `password` | not supported | not supported |
| **Provider** | Regex-based | `aws_access_key_id` | most, by default | some |

Published precision levels for the generic patterns ("Precision levels are estimated based on the pattern type's typical false positive rates"):

| Generic pattern | Precision |
|---|---|
| `ec_private_key`, `generic_private_key`, `mongodb_connection_string`, `mysql_connection_url`, `openssh_private_key`, `pgp_private_key`, `postgres_connection_string`, `rsa_private_key` | **High** |
| `http_basic_authentication_header`, `http_bearer_authentication_header` | **Medium** |

The push-protection posture is the real precision mechanism: GitHub blocks a push only for patterns it is confident about, and explicitly notes that "Push protection only supports the most recent token versions that secret scanning can identify with confidence. This avoids push protection blocking commits unnecessarily when a result may be a false positive, which is more likely to happen with legacy tokens." The [March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/) and [June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/) releases show the pattern: new detectors arrive as *user alerts* first, and only graduate to *push protection by default* once precision is established — e.g. in June 2026 `openrouter_api_key`, `supabase_personal_access_token`, `posthog_oauth_refresh_token`, `cloudflare_account_api_token` and `flutterwave_test_api_secret_key` all became default-blocked.

**GitHub's AI-detected tier.** GitHub's secret scanning "uses Copilot to detect generic secrets using AI" for one token, `password`. Two constraints are documented: "Push protection and validity checks are **not supported** for passwords." This is the only AI-based secret detector GitHub ships, and it is deliberately limited to *unstructured* secrets — exactly the class regex cannot express — while every provider-specific pattern stays regex-based.

### 4.4 detect-secrets: the plugin/filter/baseline model

[Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) contributes a different, and for us the most *operationally* relevant, discipline: it separates **plugins** (find) from **filters** (suppress) and maintains a **baseline** so that only *new* secrets are alerted on.

* Three plugin strategies: **regex rules** (well-structured secrets, optionally verified), an **entropy detector** (`Base64HighEntropyString`, `HexHighEntropyString`; base64 limit default 4.5, hex limit default 3.0), and a **keyword detector** (variable names like `api_key`, `secret`).
* Built-in filters: `--exclude-lines`, `--exclude-files`, `--exclude-secrets` (regex on the *value*), `--word-list` (a plain word list, matched with `pyahocorasick`), inline `# pragma: allowlist secret` / `// pragma: allowlist nextline secret`, and disable-able filters such as `is_prefixed_with_dollar_sign` and **`is_likely_id_string`** — the last is detect-secrets' built-in answer to our §3.2 problem.
* `--only-verified` ("Only flags secrets that can be verified") and `--no-verify` ("Disables additional verification of secrets via network call") — the same verification-first/verification-off axis trufflehog uses.
* `detect-secrets audit` lets a human label each baseline finding real/false, then `detect-secrets scan --stats` reports per-plugin precision. **This is the mechanism we should copy**: a per-detector precision dashboard, driven by real triage labels, is how you keep a long-tail rule set honest.
* Its one ML component is the **Gibberish Detector** — an optional `pip install detect-secrets[gibberish]` model that "attempts to determine whether a secret value is actually gibberish, with the assumption that **real** secret values are not word-like", with a pre-trained model seeded from RFCs. It is not on by default because it "will ignore secrets such as `password`".

### 4.5 What this means for our false-positive strategy

Concretely, four layers, in order:

1. **Shape gate** — a provider-specific prefix/format must match. No generic "32 hex near a word" rule without a strict keyword-and-length contract (gitleaks's `generic-api-key` model).
2. **Public-by-design deny list** — a hard-coded list from §3, matched *before* reporting. Values that appear inside a known public context (Firebase config object, Stripe `pk_`, Clerk `pk_`, Sentry DSN, Algolia search-only key, Twilio `AC` SID) are downgraded to informational or dropped entirely.
3. **Id-not-secret allowlist** — port gitleaks' `generic-api-key` identifier regex list and detect-secrets' `is_likely_id_string` idea.
4. **Verification as the final gate** — report `unverified` findings at lower severity and `verified` findings at their true severity, and label the difference in the output so an analyst knows which is which. GitGuardian's finding that **"46% of critical secrets are missed by validation-only prioritisation"** ([State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/)) is the counterweight: verification is the best *precision* tool we have, but it is not a substitute for detection, because nearly half of critical secrets have no verification endpoint at all.

---

## 5. LLM/ML-based secret detection in 2026

### 5.1 Where it actually stands

The state of the art is a **hybrid**: regex extracts candidates, an LLM classifies them. The strongest published result is [Rahman et al., "Secret Breach Detection in Source Code with Large Language Models", arXiv:2504.18784](https://arxiv.org/abs/2504.18784):

* **Method**: regex-based candidate extraction (761 regexes from [SecretBench](https://arxiv.org/abs/2303.06729)), then a **200-character context window** around each candidate is fed to an LLM that classifies it as Secret / Non-sensitive.
* **Headline**: fine-tuned **LLaMA-3.1 8B** reached **F1 = 0.9852** (precision 0.9861, recall 0.9853) on binary classification; **Mistral-7B** reached **0.982** weighted F1 on multiclass classification (Private Key / API Key and Secret / Authentication Key and Token / Other / Generic Secret / Database and Server URL / Password / Username).
* **Baseline for contrast**: "a regex-only tool would flag all candidates as secrets, yielding a theoretical precision of just 50% in this balanced setting."
* **Local deployment is explicitly evaluated** (their RQ2): "We also evaluate the feasibility of using fine-tuned, smaller models for local deployment." LLaMA-3.1-8B, Mistral-7B, CodeLLaMA-7B, DeepSeek-7B and Gemma-7B were fine-tuned with **QLoRA 4-bit + LoRA (rank 64, α 16)**, trained on a single RTX 4090 with 128 GB RAM, at **0.1924 s per sample** inference.
* **Robustness to class imbalance**: with a realistic 3,750-secret / 20,250-non-secret split, LLaMA-3.1-8B still scored **precision 0.9742 / recall 0.9730 / F1 0.9730** — only 1–3% degradation.
* **Where it still fails**: 37 false negatives out of 1,500 positives; RSA private keys that exceed the context window (mitigated by raising max input from 512 → 1024 tokens); and *contextual inconsistency* — "Identical candidate strings appeared in different code environments and received inconsistent classifications."

Their analysis also names our exact FP class as a known failure mode of *dataset labelling* rather than of the model: `pk_test_…` (a Stripe publishable key) and other "public keys" are labelled sensitive in SecretBench but benign by the model, which the authors call out as "the ambiguity that can exist in the classification of security-relevant identifiers".

Related prior art the paper cites: Saha et al., *"Secrets in source code: Reducing false positives using machine learning"* (COMSNETS 2020) — Soft-Voting Classifier, F1 86.7%; Feng et al., ICSE 2022, deep neural networks for textual password detection; and [Wahab et al., "Secret Leak Detection in Software Issue Reports using LLMs"](https://arxiv.org/html/2410.23657), which combines regex extraction with LLM-based contextual classification for GitHub issue text.

### 5.2 The other 2026 data point: GitHub's AI-detected pattern

GitHub ships exactly one AI-based secret pattern, `password`, described as "Passwords and other unstructured secrets detected using AI models" using [Copilot](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns). It has no push protection and no validity check, and it targets only the unstructured class that regex cannot express.

### 5.3 Practical verdict for a local, offline scanner

**Yes — it is practical to run locally, offline, with no data leaving the box**, with caveats:

* **Feasible:** a fine-tuned 7B–8B model (QLoRA, 4-bit) runs on one consumer GPU at ~0.19 s/sample, and a 200–300 character context window is enough to capture most of the benefit (300 chars gave a marginal F1 bump to 0.9882 for LLaMA-3.1-8B). The paper's stated motivation for local deployment — "locally hosted models eliminate usage-based costs and ensure complete control over sensitive and proprietary data, enhancing security and compliance" — is exactly our constraint.
* **Not a drop-in:** a 7B model is a large dependency for a Go scanner. The realistic integration is a **two-stage pipeline**: regex candidates (cheap, always on) → a local classifier for the *ambiguous* residual (generic `api_key`, `bearer_token`, `jwt`, `high_entropy_string`, "provider name near a value of provider length"). Those are exactly the rules that produce the FPs; the ones with exclusive prefixes (`ghp_`, `lin_api_`, `sk-ant-`) do not need a model.
* **Context matters more than model size.** Every result above is a *context* classifier. In a minified bundle, the context window is often noise — the token may be 5,000 characters from any semantic anchor. This is the biggest open question for us and should be an experiment, not an assumption.
* **Determinism.** Set temperature 0.0, as the paper does, or the same bundle will produce different findings on different runs — unacceptable for a scanner.
* **Fallback.** `detect-secrets`' **Gibberish Detector** is the lightweight, no-GPU option: a small pretrained model that classifies a candidate as word-like (probably not a secret) or not. It ships as `pip install detect-secrets[gibberish]` and is off by default because it "will ignore secrets such as `password`".

---

## 6. Verification policy

### 6.1 How verification is done safely

**The rule: one non-state-changing request, then stop.** TruffleHog states the principle explicitly: "we simply check that the credential can authenticate (or not) and move on" ([How TruffleHog Verifies Secrets](https://trufflesecurity.com/blog/how-trufflehog-verifies-secrets)). The [NHI Management Group's analysis](https://nhimg.org/articles/bug-bounty-rules-for-leaked-credentials-still-lag-real-risk/) names the same idea the **"Non-State-Changing Request"**:

> "An authentication check that does not modify records, trigger workflows, or expose protected data. It is the preferred boundary for verifying suspected leaked secrets because it provides evidence of validity while limiting the risk that validation itself becomes harmful activity."

> "The key strategic shift is from proof of impact to proof of authenticity… For many leaked machine credentials, the first question is whether the secret is real and live, not whether the researcher can demonstrate full downstream access."

The mechanics trufflehog documents:

* **Endpoint selection matters.** "We make a simple `GET` request to the `/v3/me` endpoint with an authorization token. That endpoint cannot alter the user's data in any way." They praise providers that publish a dedicated stateless verification endpoint — [Tailscale](https://tailscale.com/) is the named example.
* **HTTP status codes are not enough.** A rate-limited account returns `429 Too Many Requests` even with a valid key; Braintree "almost always returns `200 OK`" and the JSON body carries the truth. Both `200` and `429` can mean "valid" depending on the provider.
* **Network errors do not mean invalid.** "If the verification request fails to reach the SaaS provider's servers? Does that mean the credential is invalid? Of course not." Verification failure must be reported as *unknown*, never as *not-a-secret*.
* **API changes break verification silently**, and each new key format requires a new detector.

GitHub does the same thing at scale: [validity checks](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns) "automatically verify whether a detected secret is still active to help prioritize remediation", with **extended metadata** (owner, creation date, expiry, push-protection status) attached to partner patterns. As of [June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/), validity checks exist for Azure keys, Alibaba Cloud, Coveo, Databricks, Salesforce and Shopify; and in [March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/) for Airtable, **DeepSeek**, npm, Pinecone and Sentry.

### 6.2 The etiquette of verifying someone else's credential

This is the part that decides whether we are a useful tool or a liability. The governing guidance is HackerOne's, written after years of triagers rejecting valid credentials because impact wasn't proven and researchers being penalised for "testing credentials" (HackerOne CISO Chris Evans, quoted by [Truffle Security](https://trufflesecurity.com/blog/bug-bounty-hunting-leaked-credentials)).

**HackerOne's rule, verbatim:**

> "Hackers should submit the leaked credentials to the program and should NOT test their validity beyond authenticating and then immediately deauthenticating - without exercising any functionality."

And on provenance:

> "There are many concerns about the provenance of credentials. For example, there's near universal agreement that it's not ok to buy dark web data in order to prove leaked credentials."

Truffle Security's framing of the responsible minimum:

> "One solution is to limit the extent of what security researchers can do with credentials to prove they're active (ie. don't access someone else's data, just verify you can authenticate with it)."

And the warning, which is the reason this section exists in our design doc:

> "In 2019 two people who accessed Uber data from an AWS key they found on GitHub were sentenced. This is despite the fact Uber had paid them out as bug bounties."

(Also cited there: the US [Department of Justice policy](https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act) stating that hacking "in good faith" is not a CFAA violation — but the DOJ policy is not specific enough to define what "in good faith" means for credential validation, which is precisely why HackerOne wrote platform standards.)

**The NHI Management Group's practical standard** ([source](https://nhimg.org/articles/bug-bounty-rules-for-leaked-credentials-still-lag-real-risk/)):

* "Use non-state-changing requests that only confirm whether a credential is valid, and stop the workflow immediately after authentication. Pair that with clear rules that prohibit downloading data, exploring adjacent privileges, or chaining into other secrets."
* "Limit researcher exploration after validation — prohibit follow-on access checks, data retrieval, and secondary credential hunting once the secret has been authenticated."
* "If the source of the leak is unclear, ask for disclosure context, not exploit proof."

### 6.3 Our verification policy (derived)

1. **Default: do not verify.** A scanner that fires requests at third-party APIs by default is a scanner that can be abused as a credential-testing oracle. Verification must be **opt-in**, per-scan, and clearly logged.
2. **When verification is enabled, it must be read-only.** Only `GET`/`HEAD` against an endpoint documented to be non-mutating (`/v1/me`, `/v1/users`, `/v3/domains`, `/v3/scopes`, `auth.test`, `whoami-v2`, `keyinfo`, `sts:GetCallerIdentity`, `GET /1/indexes` for Algolia admin detection). Never `POST`/`PUT`/`DELETE`, never a write-scoped endpoint, never a bulk read (no `list all customers`, no `list all buckets`, no `list all repos`).
3. **Never verify a webhook by firing it.** Slack, Discord, Teams and Zapier webhooks can only be confirmed by *posting* to them, which creates a message and/or executes a third party's automation. trufflehog's `zapierwebhook` detector does exactly this — we should not. For these, report **exposure** (the URL is present in a public bundle) with severity based on what the webhook can reach, and let the site's owner confirm liveness.
4. **Never read the owner's data.** A 200 response body from `/v1/users` or `/v3/domains` is metadata about the *credential*, not the customer's data. Discard the body; only the status code (and a boolean "is admin" field where that is the whole point, e.g. Algolia) is used.
5. **One request, then stop.** No pagination, no enumeration, no "one more endpoint to confirm scope". Scope determination belongs to the credential's owner.
6. **Never chain.** A discovered credential must not be used to look for further credentials, and must not be used with any other found credential.
7. **Never touch credentials of a specific type outside a documented endpoint.** No `POST /v1/charges` (Stripe), no `POST /api/graphql` with a mutation (Linear), no `GET /v1/objects` (S3), no `GET /database` (Supabase REST), no `GET /mailbox` (email).
8. **Rate-limit, back off, and never retry on 5xx.** A 5xx is *unknown*, not *invalid*, and a retry storm against a third party's API is our harm, not theirs.
9. **Handle tokens as evidence, not as findings.** A live credential found on someone else's site is **the site owner's credential**. The correct behaviour is to report it to the owner (or to the relevant bug-bounty programme) with enough evidence to be actionable — the presence, the type, the scope — and **not** to use it beyond establishing liveness. Do not include the secret verbatim in third-party-facing reports where a partial fingerprint suffices (e.g. first 6 characters + SHA-256 of the full value), unless the programme asks for the full value.
10. **Two credential classes are out of scope for verification entirely**: anything that authenticates as a *human* (stolen user passwords, session cookies) — provenance and consent issues dominate and the risk of harm is highest ([Truffle Security](https://trufflesecurity.com/blog/bug-bounty-hunting-leaked-credentials)); and anything where the only verification path is state-changing.

### 6.4 Concretely: what we would ship

| Verifier | Endpoint | Method | Read-only? | Note |
|---|---|---|---|---|
| GitHub | `https://api.github.com/user` | GET + `Authorization: Bearer` | yes | body discarded |
| GitLab | `https://gitlab.com/api/v4/user` | GET + `PRIVATE-TOKEN` | yes | body discarded |
| Slack token | `https://slack.com/api/auth.test` | POST | yes | returns `ok:true`; no message sent |
| Discord bot | `https://discord.com/api/v8/users/@me` | GET | yes | body discarded |
| Linear | `https://api.linear.app/graphql` | POST with a read-only query | yes (non-mutating) | body discarded |
| Notion | `https://api.notion.com/v1/users` | GET | yes | body discarded |
| SendGrid | `https://api.sendgrid.com/v3/scopes` | GET | yes | scope list only |
| Mailgun | `https://api.mailgun.net/v3/domains` | GET | yes | domain list only |
| Mailchimp | `https://{dc}.api.mailchimp.com/3.0/` | GET | yes | account metadata |
| Twilio | `https://verify.twilio.com/v2/Services` | GET + Basic `AC:SECRET` | yes | list of own services |
| OpenAI | `https://api.openai.com/v1/models` | GET | yes | model list |
| Anthropic | `https://api.anthropic.com/v1/models` | GET | yes | model list |
| OpenRouter | `https://openrouter.ai/api/v1/key` | GET | yes | key metadata |
| Groq | `https://api.groq.com/openai/v1/models` | GET | yes | model list |
| DeepSeek | `https://api.deepseek.com/user/balance` | GET | yes | balance only |
| Sentry | `https://sentry.io/api/0/auth/validate` | GET | yes | body discarded |
| HuggingFace | `https://huggingface.co/api/whoami-v2` | GET | yes | username only |
| npm | `https://registry.npmjs.org/-/user/org.couchdb.user:<u>` | GET + Bearer | yes | username only |
| Postman | `https://api.getpostman.com/collections` | GET | yes | collection count only |
| Contentful | `https://api.contentful.com/organizations` | GET | yes | org list only |
| Figma | `https://api.figma.com/v1/me` | GET + `X-Figma-Token` | yes | 403 = invalid (per Figma's error docs) |
| Miro | `https://api.miro.com/v1/users/me` | GET | yes | body discarded |
| Bitly | `https://api-ssl.bitly.com/v4/user` | GET | yes | body discarded |
| AWS | `https://sts.amazonaws.com/?Action=GetCallerIdentity` | GET + signed | yes | no cost, no data |
| Supabase secret key | `https://<ref>.supabase.co/rest/v1/` | GET + `apikey`, browser `User-Agent` | yes | **401 ⇒ it is a secret key** (Supabase blocks secrets in browsers) |
| Clerk | `https://api.clerk.com/v1/users` | GET + Bearer `sk_…` | yes | body discarded |
| Algolia admin detection | `https://{appId}.algolia.net/1/indexes` | GET | yes | 403 ⇒ search-only (public); 200 ⇒ admin |
| PDFShift | `https://api.pdfshift.io/v3/credits/usage` | GET | yes | credits only |
| **Slack / Discord / Teams / Zapier webhooks** | — | — | **NO** | confirming liveness means posting to the webhook |
| **Twilio Account SID, Firebase key, Stripe `pk_`, Sentry DSN, Clerk `pk_`, Algolia search-only, Supabase publishable** | — | — | **NO** | public by design (§3) |

---

## 7. Sources

- [Intruder — "Secrets in your Bundle(.js) — The Gift Attackers Always Wanted"](https://www.intruder.io/research/secrets-detection-javascript) (11 Dec 2025, updated 6 Jan 2026)
- [The Hacker News — "Why Secrets in JavaScript Bundles are Still Being Missed"](https://thehackernews.com/2026/01/why-secrets-in-javascript-bundles-are.html) (20 Jan 2026)
- [BleepingComputer — "What 5 Million Apps Revealed About Secrets in JavaScript"](https://www.bleepingcomputer.com/news/security/what-5-million-apps-revealed-about-secrets-in-javascript/) (17 Feb 2026)
- [GitGuardian — "The State of Secrets Sprawl 2026"](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/) (17 Mar 2026) and [report landing page](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)
- [GitHub — Supported secret scanning patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns)
- [GitHub — Push protection](https://docs.github.com/en/code-security/concepts/secret-security/push-protection)
- [GitHub Changelog — Secret scanning pattern updates, March 2026](https://github.blog/changelog/2026-03-10-secret-scanning-pattern-updates-march-2026/)
- [GitHub Changelog — Secret scanning updates, June 2026](https://github.blog/changelog/2026-06-17-secret-scanning-updates-june-2026/)
- [gitleaks — `config/gitleaks.toml`](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml)
- [trufflehog — `pkg/detectors`](https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors) and [`falsepositives.go`](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/falsepositives.go)
- [Truffle Security — "How TruffleHog Verifies Secrets"](https://trufflesecurity.com/blog/how-trufflehog-verifies-secrets)
- [Truffle Security — "Bug Bounty Hunting Leaked Credentials"](https://trufflesecurity.com/blog/bug-bounty-hunting-leaked-credentials) (HackerOne platform-standards quotation)
- [NHI Management Group — "Bug bounty rules for leaked credentials still lag real risk"](https://nhimg.org/articles/bug-bounty-rules-for-leaked-credentials-still-lag-real-risk/) (non-state-changing request standard)
- [US Department of Justice — CFAA charging policy (good faith)](https://www.justice.gov/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act)
- [Yelp/detect-secrets](https://github.com/Yelp/detect-secrets) · [plugins doc](https://github.com/Yelp/detect-secrets/blob/master/docs/plugins.md) · [filters doc](https://github.com/Yelp/detect-secrets/blob/master/docs/filters.md)
- [Rahman et al. — "Secret Breach Detection in Source Code with Large Language Models", arXiv:2504.18784](https://arxiv.org/abs/2504.18784) · [HTML](https://arxiv.org/html/2504.18784v1) · [replication package](https://doi.org/10.5281/zenodo.15273217)
- [Wahab et al. — "Secret Leak Detection in Software Issue Reports using LLMs", arXiv:2410.23657](https://arxiv.org/html/2410.23657)
- [Basak et al. — SecretBench dataset, arXiv:2303.06729](https://arxiv.org/abs/2303.06729)
- [Saha et al. — "Secrets in source code: Reducing false positives using machine learning", COMSNETS 2020](https://doi.org/10.1109/COMSNETS.2020.9097458)
- [Stripe — API keys](https://docs.stripe.com/keys) (publishable keys are safe to expose) · [Restricted API keys](https://docs.stripe.com/keys/restricted-api-keys)
- [Firebase — Learn about and manage API keys for Firebase](https://firebase.google.com/docs/projects/api-keys) (public by design) · [Add Firebase to your JavaScript project](https://firebase.google.com/docs/web/setup)
- [Sentry — Data Source Name (DSN) explainer](https://docs.sentry.io/concepts/key-terms/dsn-explainer/) (DSNs are safe to keep public)
- [Supabase — API keys](https://supabase.com/docs/guides/getting-started/api-keys) · [Migrating to publishable and secret API keys](https://supabase.com/docs/guides/getting-started/migrating-to-new-api-keys)
- [Clerk — Deploy your Clerk app to production](https://clerk.com/docs/guides/development/deployment/production) · [Clerk environment variables](https://clerk.com/docs/guides/development/clerk-environment-variables)
- [Algolia — API keys](https://www.algolia.com/doc/guides/security/api-keys) · [Which API keys can I expose in my frontend?](https://support.algolia.com/hc/en-us/articles/18966776061329-Which-API-keys-can-I-expose-in-my-frontend-and-how-should-I-protect-them)
- [Twilio Help Center — How to find your Auth Token](https://help.twilio.com/articles/223136027) (Account SID = username) · [Twilio — Secure your Twilio Credentials](https://www.twilio.com/docs/usage/secure-credentials)
- [Google — Get your Google API client ID](https://developers.google.com/identity/oauth2/web/guides/get-google-api-clientid)
- [ProjectDiscovery — Nuclei GitLab personal access token template](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/tokens/gitlab/gitlab-personal-token.yaml)
- [Figma — Personal access tokens](https://developers.figma.com/docs/rest-api/personal-access-tokens/) · [Figma REST API errors](https://developers.figma.com/docs/rest-api/errors/)
