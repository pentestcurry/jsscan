# 04 — DNS Attack Surface & Subdomain Takeover (state of the art, Oct 2026)

Research deliverable for the `JS_SCANNER` Go project (subdomain enumeration → live probing → JS-aware crawl).

**Scope of evidence:** all figures below were measured/verified against live upstream repositories on 2026-10-21 unless stated otherwise.

- Fingerprint DB: [`EdOverflow/can-i-take-over-xyz`](https://github.com/EdOverflow/can-i-take-over-xyz) — [`fingerprints.json`](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json) (76 entries) + [`README.md`](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/README.md)
- Templates: [`projectdiscovery/nuclei-templates/http/takeovers`](https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers) (73 files) + [`dns/`](https://github.com/projectdiscovery/nuclei-templates/tree/main/dns) (2 files)
- Tooling: [`dnsx`](https://github.com/projectdiscovery/dnsx), [`subfinder`](https://github.com/projectdiscovery/subfinder), [`alterx`](https://github.com/projectdiscovery/alterx), [`httpx`](https://github.com/projectdiscovery/httpx), [`naabu`](https://github.com/projectdiscovery/naabu), [`Amass v5`](https://github.com/owasp-amass/amass/releases/tag/v5.0.0), [`puredns`](https://github.com/d3mondev/puredns), [`massdns`](https://github.com/blechschmidt/massdns), [`gotator`](https://github.com/Josue87/gotator), [`DNS Reaper`](https://github.com/punk-security/dnsReaper), [`BadDNS`](https://github.com/blacklanternsecurity/baddns)

---

## 1. Takeover fingerprint database — shape and scale

### 1.1 Size and classification (measured on `fingerprints.json`, 2026-10-21)

| Metric | Value |
|---|---|
| Total services | **76** |
| `status: "Vulnerable"` / `vulnerable: true` | **36** |
| `status: "Edge case"` / `vulnerable: false` | **14** |
| `status: "Not vulnerable"` / `vulnerable: false` | **26** |
| `cicd_pass: true` (CI-verified fingerprint still live) | **18** |
| `nxdomain: true` (DNS-level takeover, no HTTP body) | **4** — AWS/Elastic Beanstalk, AWS/ELB, Microsoft Azure, Discourse |
| Entries with a non-empty `cname[]` array | **28** (48 have an empty `cname[]` — a real data-quality gap) |
| Entries with `http_status` set | **2** — Helprace (301), LaunchRock (500) |

Source: [`fingerprints.json`](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json), counted programmatically.

### 1.2 The data shape (exact schema)

Each entry is a JSON object:

```json
{
  "service": "AWS/S3",
  "status": "Vulnerable",
  "vulnerable": true,
  "cname": ["s3.amazonaws.com"],
  "fingerprint": "The specified bucket does not exist",
  "http_status": null,
  "nxdomain": false,
  "cicd_pass": true,
  "discussion": "[Issue #36](https://github.com/EdOverflow/can-i-take-over-xyz/issues/36)",
  "documentation": ""
}
```

Field semantics (see [README column definitions](https://github.com/EdOverflow/can-i-take-over-xyz#all-entries)):

- **`cname[]`** — suffix(es) the victim's CNAME may point at. Matching is by *suffix*, not equality. This is the cheap pre-filter: only probe the HTTP fingerprint if the CNAME chain ends in one of these.
- **`fingerprint`** — the **exact HTTP response body substring** (or regex) the unclaimed service returns. Note some entries embed two alternatives separated by a literal backtick+space (e.g. `"Company Not Found` `There is no such company. Did you enter the right URL?"` for Canny) — a naive substring match on the whole string will fail. Split on `` ` ` `` before matching.
- **`http_status`** — expected HTTP status. Only 2 of 76 use it; the rest imply a status by the body only. `Helprace` = 301, `LaunchRock` = 500.
- **`nxdomain`** — `true` means the takeover signal is DNS-level: the CNAME target resolves NXDOMAIN (no HTTP request to make). These are the **highest-confidence** signatures because there is no body to spoof.
- **`cicd_pass`** — see below.
- **`status` vs `vulnerable`** — `status` is the human label; `vulnerable` is the machine boolean. **They are not equivalent**: all 14 `Edge case` entries have `vulnerable: false`. This is the single most important detail for a scanner — do **not** gate findings on `vulnerable` alone or you will lose every edge case, and do **not** treat `vulnerable: true` as "exploitable" either (see below).

### 1.3 What `cicd_pass` actually means (and why it matters to a CI/CD pipeline)

`cicd_pass` is the **"Verified by CI/CD"** column of the upstream README. The upstream project runs an automated job (`scripts/gen_fingerprints.py`) that re-requests every service's unclaimed page with a random `Host:` header and asserts the fingerprint string still appears. `cicd_pass: true` means **the fingerprint string was still present in the live response at the last CI run**; `cicd_pass: false` means the fingerprint could not be re-verified — either the vendor changed the page, the vendor now requires authentication before rendering the error page, or the check could not run.

The upstream docs define the column as *"Whether automated fingerprint check is currently passing"* ([README](https://github.com/EdOverflow/can-i-take-over-xyz#all-entries)).

**Why this exists for CI/CD:** the whole point is to stop a scanner from reporting a takeover that no longer reproduces. This is exactly the failure mode that a CI/CD pipeline must avoid:

- A stale fingerprint (vendor changed the error page) produces a **false positive** that gets auto-filed, and a false positive in a pipeline is worse than no finding — it burns triage, it can get the program auto-banned, and in a self-hosted "auto-fix" pipeline it can trigger a *wrong* remediation (e.g. deleting a perfectly live DNS record).
- Conversely, a fingerprint that has *just* gone stale will produce a **false negative** if you cache the DB for months.

The clearest live example of this exact churn is **Short.io**: the upstream entry still carried the 2022 fingerprint `Link does not exist`, but a live re-verification on 2026-10-15 showed that string is **absent** from the current unclaimed page and the live fingerprints are now `Domain not found` and `This domain is not configured for link redirection.` ([PR #488](https://github.com/EdOverflow/can-i-take-over-xyz/pull/488), [issue #475](https://github.com/EdOverflow/can-i-take-over-xyz/issues/475)). The PR explicitly sets `cicd_pass: true` *based on that same-day live check*, and notes *"Short.io changed their unclaimed-domain page since #260 was filed, so the old fingerprint was stale and has been replaced with the live-verified one."*

**Practical rule for this scanner:** ship the fingerprint DB as a *versioned, refreshable artifact* and stamp every finding with the `cicd_pass` value + the DB revision date. Report `cicd_pass: false` findings at lower confidence, and never auto-remediate on them.

### 1.4 `Vulnerable` vs `Edge case` vs `Not vulnerable` — the decision rule

- **`Vulnerable` (36)** — the service genuinely lets an attacker claim the unclaimed name and serve content under the victim's hostname. Example: AWS/S3 → `The specified bucket does not exist`.
- **`Edge case` (14)** — the unclaimed state is reachable but exploitation depends on an extra condition (a paid tier, an account-type restriction, whether a fresh instance can be bound to the hostname). Examples: **GitHub Pages** (`There isn't a GitHub Pages site here.`), **Heroku** (`No such app`), **Netlify** (`Not Found - Request ID:`), **Vercel** (`DEPLOYMENT_NOT_FOUND.`), **Shopify** (`Sorry, this shop is currently unavailable.`), **Wix** (upstream notes a ~US$7 premium account is needed to test), **Intercom**, **Tilda**, **Tumblr**, **Webflow**, **Frontify**, **Landingi**, **Mashery**, **Solace Cloud**. Treat these as **reportable but lower-confidence** — and read the `discussion` link, because it usually states the exact precondition.
- **`Not vulnerable` (26)** — the dangling record is a misconfiguration but **not exploitable**: the vendor now requires domain verification / ownership proof. Examples: **GitLab**, **Statuspage** (they added DNS verification to block this — [upstream note](https://help.statuspage.io/knowledge_base/topics/domain-ownership)), **HubSpot**, **Zendesk**, **Kinsta**, **Acquia**, **Fastly**, **CloudFront**, **Sendgrid**, **Gitlab**, **Squarespace**, **WP Engine**, **Freshdesk**, **Mailchimp**, **Google Sites**, **Google Cloud Storage**, **Unbounce**, **UserVoice**, **AWS/ELB**, **Dreamhost**, **Feedpress**, **Firebase**, **Fly.io**, **Desk**, **Akamai**, **Key CDN**, **Instapage**.

**A crucial 2025-2026 correction: `Not vulnerable` ≠ "not broken".** Two services were *reclassified* recently:

- **Azure `cloudapp.net` → Not Vulnerable.** Azure Cloud Services (Extended Support) is being retired (**31 March 2027**) and new Cloud Services can no longer be created to claim the old labels, so the dangling CNAME is no longer exploitable — but the DNS record should still be removed ([issue #465](https://github.com/EdOverflow/can-i-take-over-xyz/issues/465)).
- **AWS/S3 Regional Namespace → Not Vulnerable.** AWS introduced account-regional namespaces for S3 general-purpose buckets: the classic global endpoint `s3.amazonaws.com` is still vulnerable, but `s3.<region>.amazonaws.com` endpoints are bound to a specific account+region and the takeover vector is eliminated ([PR #472](https://github.com/EdOverflow/can-i-take-over-xyz/pull/472), [AWS blog](https://aws.amazon.com/blogs/aws/introducing-account-regional-namespaces-for-amazon-s3-general-purpose-buckets/)).
- **Pantheon → "No Longer Vulnerable"** reported 2025-12-09 ([issue #467](https://github.com/EdOverflow/can-i-take-over-xyz/issues/467)) — the upstream `Vulnerable` flag has not yet caught up.

**Rule for the scanner:** treat `vulnerable: true` as "report at high confidence", `Edge case` as "report at medium confidence with the precondition quoted", and `Not vulnerable` as **suppress** (but optionally surface as an informational "dangling record, not exploitable" hygiene finding). Hard-coding any of these lists without a refresh mechanism will go stale within weeks.

---

## 2. Top 20 takeover services

Fingerprints are the **exact strings** from [`fingerprints.json`](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json); CNAME suffixes likewise. `nxdomain` and `http status` columns are the upstream fields. "Prevalence" is my ranking of real-world CNAME frequency (tier = how often that provider suffix shows up in an org's DNS estate), cross-checked against which services have both an upstream entry and a nuclei template (i.e. which are actually seen by tooling in the wild).

| # | Service | CNAME suffix (match by suffix) | Fingerprint (exact string) | nxdomain? | HTTP status | Vulnerable? | Notes |
|---|---|---|---|---|---|---|---|
| 1 | **AWS/S3** | `s3.amazonaws.com` | `The specified bucket does not exist` | no | 404 (implied) | ✅ true (`cicd_pass: true`) | Highest-prevalence cloud target. Nuclei `aws-bucket-takeover.yaml` adds `BucketName` + excludes Aliyun/Ksyun/Huawei OSS hosts and S3-accelerator `…-<12digit>-…-an.s3.<region>.amazonaws.com` pattern. **Regional endpoints `s3.<region>.amazonaws.com` are NOT vulnerable** ([PR #472](https://github.com/EdOverflow/can-i-take-over-xyz/pull/472)). |
| 2 | **GitHub Pages** | `github.io` (and `*.github.io` labels) | `There isn't a GitHub Pages site here.` | no | 404 | ⚠️ **Edge case** (`vulnerable: false`) | Upstream `cname[]` is **empty** — match on the `github.io` suffix yourself. Nuclei adds 3 more variants: `For root URLs (like http://example.com/) you must provide an index.html file`, `The site configured at this address does not contain the requested file.`, `For root URLs (like <code>http://example.com/</code>)`. **Now materially safer**: GitHub requires domain ownership verification (TXT/`.well-known`) for custom domains, which blocks the classic claim — see [underemployed's write-up](https://underemployed.github.io/blogs/github-domain-ownership) and [a real hijack post-mortem](https://filipmikina.com/blog/stolen-github-page). |
| 3 | **Microsoft Azure** (17 suffixes) | `cloudapp.net`, `cloudapp.azure.com`, `azurewebsites.net`, `blob.core.windows.net`, `azure-api.net`, `azurehdinsight.net`, `azureedge.net`, `azurecontainer.io`, `database.windows.net`, `azuredatalakestore.net`, `search.windows.net`, `azurecr.io`, `redis.cache.windows.net`, `servicebus.windows.net`, `visualstudio.com` (+ dups) | `NXDOMAIN` | **yes** | — | ✅ true (`cicd_pass: true`) | **DNS-level signature — no HTTP needed, no body to spoof.** Nuclei `dns/azure-takeover-detection.yaml` extends the suffix list with `.azure-mobile.net`, `.azurefd.net`, `.azurewebsites.windows.net`, `.web.core.windows.net`. **`cloudapp.net` is now Not Vulnerable** ([issue #465](https://github.com/EdOverflow/can-i-take-over-xyz/issues/465)) — Cloud Services ES retires 2027-03-31. |
| 4 | **AWS/Elastic Beanstalk** | `elasticbeanstalk.com` (region-scoped: `….<us\|af\|ap\|ca\|eu\|me\|sa\|il>-<north\|east\|west\|south\|northeast\|southeast\|central>-<1-9>.elasticbeanstalk.com`) | `NXDOMAIN` | **yes** | — | ✅ true (`cicd_pass: true`) | Nuclei `dns/elasticbeanstalk-takeover.yaml` **requires the region prefix** — only region-qualified CNAMEs are hijackable. Template comment: *"Only CNAMEs with region specification are hijackable… Do not report this without claiming the CNAME"* — verify with `aws elasticbeanstalk check-dns-availability`. |
| 5 | **Heroku** | `herokuapp.com` | `No such app` | no | 404 | ⚠️ **Edge case** | No upstream `cname[]` (fill in `herokuapp.com` yourself). |
| 6 | **Netlify** | `netlify.app` | `Not Found - Request ID:` | no | 404 | ⚠️ **Edge case** | No upstream `cname[]`. |
| 7 | **Vercel** | `vercel.app` | `DEPLOYMENT_NOT_FOUND.` | no | 404 | ⚠️ **Edge case** | Upstream `cname[]` contains a **data bug**: `["https://nonexistent-example.vercel.com/"]` (a full URL, not a suffix) — normalise before matching. |
| 8 | **Shopify** | `myshopify.com` | `Sorry, this shop is currently unavailable.` | no | 404 | ⚠️ **Edge case** | No nuclei template (upstream-only). |
| 9 | **Fastly** | `fastly.net` | `Fastly error: unknown domain:` | no | 404 | ❌ **Not vulnerable** | Fastly holds the domain. |
| 10 | **Amazon CloudFront** | `cloudfront.net` | `ViewerCertificateException` | no | 403 | ❌ **Not vulnerable** | AWS hardened this ([AWS post](https://aws.amazon.com/blogs/networking-and-content-delivery/continually-enhancing-domain-security-on-amazon-cloudfront/)). |
| 11 | **AWS/ELB** | `elb.amazonaws.com` | `NXDOMAIN` | **yes** | — | ❌ **Not vulnerable** (`cicd_pass: false`) | NXDOMAIN but AWS holds the name. |
| 12 | **GitLab** | `gitlab.io` | *(empty fingerprint)* | no | 404 | ❌ **Not vulnerable** | GitLab requires domain verification; upstream `cname[]` is empty. |
| 13 | **Bitbucket** | `bitbucket.io` | `Repository not found` | no | 404 | ✅ true (`cicd_pass: true`) | Nuclei also asserts the `Content-Type: text/plain` header. |
| 14 | **Tumblr** | `tumblr.com` | `Whatever you were looking for doesn't currently exist at this address` | no | 404 | ⚠️ **Edge case** | No upstream `cname[]`. |
| 15 | **Webflow** | `webflow.io` / `proxy-ssl.webflow.com` | `The page you are looking for doesn't exist or has been moved.` | no | 404 | ⚠️ **Edge case** | No upstream `cname[]`. |
| 16 | **Wix** | `wixdns.net` | `Looks Like This Domain Isn't Connected To A Website Yet!` | no | 404 | ⚠️ **Edge case** | Nuclei `wix-takeover.yaml` matches `ConnectYourDomain Error | Wix.com` + status 404 + host must not end in `.wix.com`/`.wixdns.net`. Template description: *"This subdomain take over would only work on an edge case when the account was deleted. You will need a premium account (~ US$7) to test the take over."* |
| 17 | **Zendesk** | `zendesk.com` | `Help Center Closed` | no | 404 | ❌ **Not vulnerable** | Nuclei also matches `this help centre no longer exists` (case-insensitive). |
| 18 | **Pantheon** | `pantheon.io` | `404 error unknown site!` | no | 404 | ✅ true *(but see notes)* | Nuclei matches `The gods are wise, but do not know of the site which you seek.` and excludes `apigee.io` hosts. **2025-12-09: reported "Pantheon.io No Longer Vulnerable"** ([issue #467](https://github.com/EdOverflow/can-i-take-over-xyz/issues/467)) — upstream flag lags; verify before reporting high-confidence. |
| 19 | **Help Scout** | `helpscoutdocs.com` | `No settings were found for this company:` | no | 404 | ✅ true (`cicd_pass: true`) | No upstream `cname[]` beyond `helpscoutdocs.com`. |
| 20 | **Ngrok** | `ngrok.io` | `Tunnel .*.ngrok.io not found` | no | 404 | ✅ true | Nuclei matches both `ngrok.io not found` and `Tunnel *.ngrok.io not found`. Also `ngrok-free.app` / `ngrok.app` in the wild — extend the suffix list. |

### 2.1 Runners-up worth implementing (11–30)

| Service | CNAME suffix | Fingerprint (exact) | Vulnerable? | Notes |
|---|---|---|---|---|
| ReadTheDocs | `readthedocs.io` | `The link you have followed or the URL that you entered does not exist.` | ✅ true | Nuclei uses the shorter `unknown to Read the Docs` |
| WordPress.com | `wordpress.com` | `Do you want to register .*.wordpress.com?` | ✅ true (`cicd_pass: true`) | Nuclei adds `.wordpress.com</em> doesn&#8217;t&nbsp;exist` + negative `cannot be registered` |
| LaunchRock | `launchrock.com` | `HTTP_STATUS=500` | ✅ true | Only entry besides Helprace with a status code |
| Ghost | `ghost.io` | `Site unavailable\.&#124;Failed to resolve DNS path for this host` | ✅ true | Regex alternation; nuclei matches redirect to `error.ghost.org`/`offline.ghost.org` + 302 |
| Readme.io | `readme.io` | `The creators of this project are still working on making everything perfect!` | ✅ true | Nuclei uses the newer `Project doesnt exist... yet!` |
| HelpJuice | `helpjuice.com` | `We could not find what you're looking for.` | ✅ true (`cicd_pass: true`) | |
| Surge.sh | `na-west1.surge.sh` | `project not found` | ✅ true (`cicd_pass: true`) | Nuclei: body `project not found` + status 404 |
| JetBrains YouTrack | `youtrack.cloud` | `is not a registered InCloud YouTrack` | ✅ true | |
| SurveySparrow | `surveysparrow.com` | `Account not found.` | ✅ true (`cicd_pass: true`) | |
| Helprace | `helprace.com` | `HTTP_STATUS=301` | ✅ true | `http_status: 301` |
| Cargo Collective | `subdomain.cargocollective.com`, `cargocollective.com` | `404 Not Found` | ✅ true | **CNAME suffixes added 2026-10-10** ([PR #486](https://github.com/EdOverflow/can-i-take-over-xyz/pull/486)); previously `cname[]` was empty, so scanners could not map records to it |
| DigitalOcean | `ns.digitalocean.com` | `Domain uses DO name servers with no records in DO.` | ✅ true | NS-flavoured, not CNAME |
| Statuspage | `statuspage.io` | *(empty)* | ❌ not vulnerable | Vendor added DNS ownership verification |
| HubSpot | `hs-sites.com` | `This page isn't available` | ❌ not vulnerable | Nuclei also matches `x-hubspot-notfound` header + `x_hs_reason` |
| Kinsta | `kinsta.com` | `No Site For Domain` | ❌ not vulnerable | |
| Mashery | `mashery.io` | `Unrecognized domain` | ⚠️ edge case | Nuclei: `Unrecognized domain <strong>` |
| Intercom | `intercom.io` | `Uh oh. That page doesn't exist.` | ⚠️ edge case | Nuclei: `<h1 class="headline">Uh oh. That page doesn’t exist.</h1>` + `This page is reserved for artistic dogs.` |
| Tilda | `tilda.ws` | `Please renew your subscription` | ⚠️ edge case | Nuclei matches `Please go to the site settings and put the domain name in the Domain tab.` and **negatively** excludes `<title>Please renew your subscription</title>` |
| Frontify | `frontify.com` | `` `404 - Page Not Found` `Oops… looks like you got lost `` | ⚠️ edge case | Two alternatives joined by backtick-space |
| Landingi | `landingi.com` | `It looks like you’re lost...` | ⚠️ edge case | Curly apostrophe |

### 2.2 2025-2026 new vectors not yet in the upstream table

| Service | CNAME suffix | Fingerprint | Status | Source |
|---|---|---|---|---|
| **Solace Cloud** (event-mesh SaaS) | `messaging.solace.cloud` | `Service instance not found` (HTTP 404) | ⚠️ Edge case, PR open 2026-10-15 | [issue #481](https://github.com/EdOverflow/can-i-take-over-xyz/issues/481), [PR #489](https://github.com/EdOverflow/can-i-take-over-xyz/pull/489) |
| **knowledgebase.com / knowledgebase.ai / kb.help** | `public.kb.help` → `lb-kb-caddy-*.elb.us-east-1.amazonaws.com` | *TLS handshake failure* — `tlsv1 alert internal error` / `ERR_SSL_PROTOCOL_ERROR` | reported 2026-02-25 | [issue #470](https://github.com/EdOverflow/can-i-take-over-xyz/issues/470) |
| **st0pl1ght** | `st0pl1ght.com` | (video PoC) | reported 2026-03-04 | [issue #471](https://github.com/EdOverflow/can-i-take-over-xyz/issues/471) |
| **Short.io** (refreshed fingerprint) | `cname.short.io` | `Domain not found` / `This domain is not configured for link redirection.` | ✅ Vulnerable, `cicd_pass: true` | [PR #488](https://github.com/EdOverflow/can-i-take-over-xyz/pull/488) |
| **Lovable** (AI app builder) | `lovable.app` | — | ❌ **Not vulnerable** (added 2025-11-14) | [PR #463](https://github.com/EdOverflow/can-i-take-over-xyz/pull/463) |
| **GoDaddy parked domain** | `godaddy.com` / `afternic.com` / `wsimg.com` | `parking-lander` / `window.LANDER_SYSTEM` | nuclei-only, severity `medium`, CWE-404 | [nuclei `godaddy-parked-domain.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/godaddy-parked-domain.yaml) |
| **Framer** (AI/website builder) | `framer.com` | `Site Not Found | Framer` | nuclei-only | [nuclei `framer-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/framer-takeover.yaml) |
| **GitBook** | `gitbook.io` | `If you need specifics, here's the error` + `Domain not found` | nuclei-only | [nuclei `gitbook-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/gitbook-takeover.yaml) |
| **Softr** (AI app builder) | `softr.io` | `The application you were looking for was built on Softr` + `Get started with Softr`, status 404 | nuclei-only | [nuclei `softr-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/softr-takeover.yaml) |
| **Squadcast / Better Stack (Uptime)** | `squadcast.com`, `uptime.betterstack.com` | `There doesn’t seem to be an active status page associated with this URL.` / `<html><body>You are being <a href="https://uptime.betterstack.com">redirected</a>.</body></html>` (302) | nuclei-only | [nuclei `squadcast-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/squadcast-takeover.yaml), [`uptime-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/uptime-takeover.yaml) |
| **HelpDocs / GoHire / Astral?** | `helpdocs.io`, `gohire.io` | `You've tried to access an account/page that does not exist` / `You may have followed an invalid link or the job you are looking for has been archived` | nuclei-only, issues #402/#403 | [nuclei `helpdocs-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/helpdocs-takeover.yaml), [`gohire-takeover.yaml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/takeovers/gohire-takeover.yaml) |

**Trend read (2025-2026):** the new vectors are (a) **AI-app-builder / low-code SaaS** — Lovable, Softr, Framer, Aha, Sprintful — which mint customer subdomains on shared infrastructure and are frequently abandoned, (b) **status-page / observability SaaS** — Squadcast, Better Stack, Pingdom, Statuspage — and (c) **CNAME chains through a load balancer** — the `knowledgebase.com` case resolves `help.victim.tld → public.kb.help → lb-kb-caddy-*.elb.us-east-1.amazonaws.com`, i.e. the takeover surface is **two hops deep** and the signature is a *TLS* failure, not a body string. Your matcher must therefore resolve the **full CNAME chain**, not just the first hop.

### 2.3 What nuclei does that the fingerprint DB does not (and vice versa)

- **nuclei adds 73 HTTP templates + 2 DNS templates** covering services the DB marks *Not vulnerable*/*Edge case* but which are still worth a look (GitBook, Softr, Framer, GoDaddy parked, Wasabi buckets, Worksites, Redirect.pizza, GreatPages, SimpleBooklet, Aha, Announcekit, Teamwork, Tave, Wishpond, Vendor, Product…). [`http/takeovers`](https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers)
- Every nuclei takeover template has the guard **`dsl: Host != ip`** — it will not fire if the "host" is a bare IP. **Your scanner must replicate this**, otherwise every direct-IP target in your list matches a fingerprint.
- Nuclei templates also extract the **`cname`** field (`extractors: - type: dsl / dsl: - cname`) so the finding carries the CNAME chain as evidence. Do the same.
- Nuclei's `matches-condition: and` semantics mean **body AND status** are both required — matching body alone produces false positives. Several templates add **negative** matchers (e.g. Tilda excludes the "renew your subscription" title; Wix excludes `.wix.com`/`.wixdns.net` hosts; the AWS bucket template excludes Aliyun/Ksyun/Huawei OSS hosts). Copy these negatives.
- Two nuclei templates are **DNS-first**: `dns/azure-takeover-detection.yaml` and `dns/elasticbeanstalk-takeover.yaml` assert `NXDOMAIN` + a CNAME regex. These are the pattern for the 4 `nxdomain: true` entries.
- The **DNS Reaper** signature set is a third, independent corpus: ~50 signature files including generic heuristics — `_generic_cname_found_but_404_http.py`, `_generic_cname_found_but_404_https.py`, `_generic_cname_found_but_unregistered.py`, `_generic_cname_found_doesnt_resolve.py`, `_generic_zone_missing_on_ns.py` ([signatures/](https://github.com/punk-security/dnsReaper/tree/main/signatures)). The generic ones are valuable: they catch *any* vendor that returns 404 on an unclaimed name — which is exactly where new takeovers appear before anyone has written a fingerprint for them.
- **BadDNS** ([blacklanternsecurity/baddns](https://github.com/blacklanternsecurity/baddns)) auto-pulls new signatures from **nuclei and DNS Reaper** via CI and converts them, and flags *any* dangling record even without a known signature — the developer states the motivation plainly: *"there's no single entity maintaining a comprehensive, up-to-date signature database"* and *"BadDNS also flags any dangling records—whether a known exploitation technique exists or not. This provides a foundation for further research into new takeovers which might not have signatures yet"* ([Help Net Security, 2025-02-03](https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/)).

---

## 3. DNS record pivots beyond CNAME

### 3.1 What is reachable with only the apex domain

All of these are **apex-level queries** and therefore in scope for a scanner that starts from one apex domain: `TXT`, `MX`, `CAA`, `NS`, `SOA`, `AXFR`, `NSEC`. You need no subdomain list to issue them. `dnsx` exposes every one of them (`-txt -mx -caa -ns -soa -axfr`, and `-recon` for "all of the above") ([dnsx README](https://github.com/projectdiscovery/dnsx#query)). Amass v5 added a dedicated **TXT record service-discovery handler** and a **DNS TXT SD plugin** ([v5.0.0 changelog](https://github.com/owasp-amass/amass/releases/tag/v5.0.0)).

The *targets* you discover (an SPF include belonging to Google, an MX host at Proofpoint) are **third-party domains and out of scope for probing** — but they are still valuable as **vendor fingerprinting** and, sometimes, as **in-scope hostnames** (see SPF below).

### 3.2 TXT / SPF `include:` chains — the concrete technique

**Step 1 — pull the apex SPF.**
```bash
dig +short TXT example.com | grep -i 'v=spf1'
# v=spf1 include:_spf.google.com include:spf.protection.outlook.com ... -all
```

**Step 2 — parse the mechanisms.** The lookup-triggering mechanisms are `include:`, `a`, `mx`, `ptr`, `exists:`, `redirect=`. For each `include:`/`redirect=` target, the target domain is **itself a TXT record to fetch**:
```bash
dig +short TXT _spf.google.com
# v=spf1 include:_spfnet.google.com ...
```
Recurse (max 10 DNS lookups is the SPF limit — [RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208), explained by [MailTester](https://mailtester.com/blog/fix-spf-include-chain-recursion-limit-exceeded/)).

**Step 3 — the enumeration pivot.** Two things fall out:
1. **The include target may be *in scope*.** Many orgs self-host their SPF policy at a subdomain of their own domain (`include:mail.example.com`, `include:_spf.example.com`). That label is a real, resolvable host and it is frequently the **SPF/DKIM verification endpoint** — often the only record that leaks the mail vendor.
2. **The include target leaks the third-party SaaS**, and the *label* of that SaaS is a candidate for dangling-record checks on that SaaS's own domain. More usefully for us: knowing the exact vendor (`_spf.google.com` → Google Workspace, `spf.protection.outlook.com` → Microsoft 365, `include:spf.protection.outlook.com` → Proofpoint/Proofpoint SEG) tells you which **CNAME suffixes to expect elsewhere** (e.g. `outlook.com` `mail.protection.outlook.com` `spf.protection.outlook.com`).

**Step 4 — the other TXT records, not just SPF.** `dig +short TXT example.com` also returns:
- **DKIM selectors** — `selector1._domainkey.example.com` (a real, resolvable subdomain). Brute-forcing common selectors (`selector1/2`, `google`, `default`, `k1`, `s1`, `smtp`, `mail`, `dkim`, `zoho`, `mandrill`, `sendgrid`, `mailjet`, `postmark`, `klaviyo`) is a cheap, high-yield subdomain source that **no CT log will contain** because DKIM records are not certificates.
- **Domain-ownership verification tokens** — `google-site-verification=…`, `MS=…`, `facebook-domain-verification=…`, `atlassian-domain-verification=…`. These name the SaaS the org has an account with, and each token's *value* is unique to the org (so it is a strong "this host is theirs" signal, and it can be used for subdomain enumeration of the SaaS's own domain).
- **MTA-STS / TLS-RPT / DMARC** — `mta-sts.example.com`, `_smtp._tls.example.com`, `_dmarc.example.com` (the latter returns `v=DMARC1; rua=mailto:dmarc@example.com`).

**Tools:**
- [`dnsx -txt -recon`](https://github.com/projectdiscovery/dnsx#query) — batch TXT/ALL extraction, JSONL out, template fields `{{txt}}`.
- **WintelGuy SPF Lookup** ([wintelguy.com/spf-lookup.pl](https://wintelguy.com/spf-lookup.pl)) — performs the *recursive* SPF lookup and consolidates all A/MX/PTR/IP references into separate tables; this is the reference implementation of "walk the include chain".
- **JSsec SPF Record Tree Viewer** ([jssec.com/tools/spf-tree](https://jssec.com/tools/spf-tree)) — visualises includes, nested lookups, identified services and lookup depth.
- **DNSai SPF Analyzer** ([dnsai.com/spf-analyzer](https://dnsai.com/spf-analyzer/)) — counts lookups against the 10-lookup limit and *identifies the service behind each include*.
- **Amass v5** — TXT record service-discovery handler + DNS TXT SD plugin ([v5.0.0 changelog](https://github.com/owasp-amass/amass/releases/tag/v5.0.0)).
- **`dmarc` / `spf-record` style tools** — for DMARC policy extraction (`rua=`, `ruf=`, `pct=`) which leaks the *reporting mailbox* (often on a different, sometimes internal-looking host).

### 3.3 MX — email providers and their subdomains

```bash
dig +short MX example.com
# 10 mail.example.com.        <- may be IN SCOPE (own domain)
# 10 aspmx1.google.com.       <- third-party vendor
```
- The **exchange host** is often an in-scope subdomain (`mail.example.com`, `mx1.example.com`). Resolve it, get its A/AAAA **and** its own MX/PTR.
- The **vendor host** identifies the mail platform: `aspmx*.google.com` → Google Workspace; `*.protection.outlook.com` → Microsoft 365; `mx*.pphosted.com` / `email.protection.outlook.com` → Proofpoint; `mx*.secureserver.net` → GoDaddy; `*.zoho.com` → Zoho; `*.markelyne.com` / `*.mimecast.com` → Proofpoint/Mimecast.
- **The MX host's own DNS is a pivot**: `dig MX mail.example.com` (a *sub-domain* MX record — anti-spam gateways like Proofpoint publish `mail.example.com MX s01.mx.email.protection.outlook.com`).
- **Dangling MX** is a real but rarer vector: BadDNS ships an `mx` module that *"Check[s] for dangling MX records and assess[es] their base domains for availability"* ([HNS 2025-02-03](https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/)).
- The **PTR** of the MX IP often points back to an in-scope name (`mail.example.com`) — `dnsx -ptr` over the MX IPs closes the loop.

### 3.4 CAA — the CA reveals the CDN

```bash
dig +short CAA example.com
# 0 issue "letsencrypt.org"
# 0 issuewild "sectigo.com"
# 0 iodef "mailto:security@example.com"
```
- `issue`/`issuewild` names the **CA**; a CA *domain* in the value (not a `ca-` label) leaks the CA vendor's own hosting (`pki.goog`, `sectigo.com`, `digicert.com`).
- CAA is also a **hardening lever**: if the org publishes CAA, then a dangling CNAME to a SaaS that has **its own** CAA restriction may not be claimable. Conversely, the *absence* of CAA on a takeover-prone subdomain is a signal worth reporting.
- **`iodef`** leaks a security contact mailbox (often an alias on a different domain).
- CAA is also a **name-enumeration** lever for the CA's own domain: `pki.goog` → `pki.goog` resolves and is a subdomain of a Google domain you may already have in scope.

### 3.5 NS — the hosting provider, and NS-based takeover

```bash
dig +short NS example.com
# ns1.example.com
# ns2.provider-dns.com
```
- The **NS hostnames are subdomains to test** (`ns1.example.com` is in scope) and their A/AAAA identify the DNS host (Route 53, Cloudflare, DigitalOcean, etc.).
- **Delegated sub-zones** (`sub.example.com NS ns1.someprovider.com`) are a takeover vector in their own right: if you delete your zone at the provider, the NS record stays and someone can re-create a zone with the same name — **NS takeover**. DNS Reaper ships `aws_ns.py` and `wordpress_com_ns.py` for this; BadDNS has an `ns` module and a `_generic_zone_missing_on_ns.py` signature; `dnsx` has `-axfr` and `-ns`.
- **AXFR (zone transfer)** is the highest-value single query: if it succeeds you get the entire zone — every internal name — in one request. `dnsx -axfr` ([dnsx](https://github.com/projectdiscovery/dnsx#query)); Amass lists "Zone transfers" as a DNS technique ([Amass README](https://github.com/owasp-amass/amass#information-gathering-techniques-used)); BadDNS has a `zonetransfer` module. Most managed DNS blocks it, but legacy and regional providers still leak it.

### 3.6 SOA — the provider's own subdomain leaks in the rdata

```bash
dig +short SOA example.com
# ns1.provider-dns.com. hostmaster.provider-dns.com. 2026102101 3600 600 604800 300
```
- **RNAME (`hostmaster.…`)**: the second field is an email-style name of the DNS operator — `hostmaster.cloudflare.com`, `hostmaster.dns.google`, `hostmaster.awsdns-…`. That is the **provider's own subdomain**, which identifies the DNS host immediately and is a candidate for the provider's own dangling checks.
- **Serial**: the `YYYYMMDDnn` format leaks the **last zone-change date** — a fresh serial (today) on a subdomain you expected to be dead means it was just re-created; a 2023 serial means the zone hasn't been touched in 3 years (likely abandoned → higher takeover probability).
- **Refresh/Retry/Expire/MinTTL**: `1800 / 900 / 604800 / 300` is the classic Cloudflare default; `3600/600/604800/300` is Route 53. These are reliable **CDN/DNS-provider fingerprints**.
- Amass v5 models SOA as a first-class asset relation (`BasicDNSRelation`) ([v5.0.0 changelog](https://github.com/owasp-amass/amass/releases/tag/v5.0.0)).

### 3.7 DNS-in-HTTPS (DoH) as the transport for all of the above

- **RFC 8484** endpoints that are acceptable for a scanner: `https://dns.google/dns-query` (GET+POST) and `https://dns.google/resolve?` (JSON API, GET only) ([Google Public DNS DoH docs](https://developers.google.com/speed/public-dns/docs/doh)); `https://cloudflare-dns.com/dns-query` ([Cloudflare 1.1.1.1 DoH docs](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)); Quad9 `https://dns.quad9.net/dns-query`.
- `dnsx` accepts **TCP/UDP/DOH/DOT** resolver formats in one `-r` list ([dnsx README](https://github.com/projectdiscovery/dnsx#features)), and `retryabledns` (the library underneath) explicitly supports *"Compatible with various DNS resolver protocols (TCP, UDP, DoH, and DoT)"* with `doh`/`dot` prefixes ([retryabledns README](https://github.com/projectdiscovery/retryabledns#features)).
- Default `dnsx` resolvers are **Google, Cloudflare, Quad9** ([dnsx README](https://github.com/projectdiscovery/dnsx#notes)).
- DoH is also a **finding surface in its own right**: the `http/miscellaneous/detect-dns-over-https.yaml` nuclei template detects DoH support, and `dns-sentinel` (2026) audits *"SPF (10-lookup limit, +all, ptr), DMARC, DKIM key strength, MX/null MX, MTA-STS, TLS-RPT, CAA, DNSSEC via DoH"* ([MrLouisWright/dns-sentinel](https://github.com/MrLouisWright/dns-sentinel)).

### 3.8 Summary of pivots and their ROI

| Record | In scope with apex only? | What it leaks | Cost | Priority |
|---|---|---|---|---|
| **TXT** (SPF/DKIM/verify) | ✅ yes | mail SaaS, DKIM selectors (`sel._domainkey`), ownership tokens | 1 query + N include recursion | **P0** |
| **MX** | ✅ yes | mail provider + in-scope exchange host | 1 query | **P0** |
| **NS** | ✅ yes | DNS host, in-scope NS hostnames, delegated sub-zones (NS-takeover) | 1 query | **P0** |
| **SOA** | ✅ yes | DNS provider (rdata), zone-change recency (serial) | 1 query | **P1** |
| **CAA** | ✅ yes | CA/CDN vendor, security-contact domain | 1 query | **P1** |
| **AXFR** | ✅ yes (one AXFR query) | the entire zone | 1 query, huge payoff if open | **P0** (cheap to try, high variance) |
| **NSEC walking** | ✅ yes (if DNSSEC+NSEC) | full zone enumeration | many queries, rarely applicable | **P2** |
| **DoH** | ✅ transport | not a leak — it is the transport | free | **P0** (transport) |

---

## 4. Passive sources: what works, what is noise

### 4.1 The measured baseline

The one published, reproducible yield measurement I found for a real target ([astrae.us, 2026-06-24](https://astrae.us/blog/subdomain-enumeration-free-sources)) — *"a real ten-person startup's domain"*:

| Source | Subdomains found | Notes from the same write-up |
|---|---|---|
| CT logs (**crt.sh**) | **~140** (90 still resolved) | "the highest-yield source for a first pass" |
| Passive DNS (SecurityTrails, on an existing key) | **~70** | 25 of them **not** in the CT set |
| Brute force (puredns + tailored wordlist) | **~20 additional** | neither CT nor passive caught them |
| Internet-wide scan (Censys TLS certs) | **10** hosts with internal subdomain refs | 6 not in any DNS query log |
| Google `site:` queries | **8 additional** | found in old marketing pages |
| **Combined** | **151 distinct subdomains that resolved** | the org's own DNS dashboard showed **47** |

Other hard facts from the same source:
- **SecurityTrails free API access for new signups has been effectively closed since roughly 2024**; if you already have a key it still works. (SecurityTrails was acquired by Recorded Future in January 2022.) — **if you have no key, passive DNS is the hardest tier to get.**
- **Censys free tier is credit-limited** — 100 lookups/month on the new Platform, since the old unlimited Search was retired for free accounts in 2025.
- **crt.sh has a default 500-result truncation** that trips up any SaaS with thousands of certs — Astraeus explicitly raises past it and adds **certspotter** as the second CT aggregator.
- **Subfinder is passive-only**; its brute-force module was removed in v2.0 and `-all` just enables every passive source, it does not add active probing ([astrae.us](https://astrae.us/blog/subdomain-enumeration-free-sources); confirmed by the [subfinder README](https://github.com/projectdiscovery/subfinder#usage), whose flag list has no brute-force option).
- **"subdomains-top1million"** is not a source at all — it is a *wordlist*, and belongs to the brute-force tier, not the passive tier. The write-up's equivalent is the **SecLists ~20k** list plus a *tailored* list of the org's own naming conventions (`jp-eu-prod`, `k8s-staging-us`) — *"The wordlist matters more than the tool."*

### 4.2 Ranked passive-source table

Rank = expected yield on a real bug-bounty target, after accounting for key requirements, breakage and noise. "Yield" is only stated numerically where a source publishes a measurement; elsewhere I mark it as **no published measurement** and rank on structural grounds (is it CT? is it passive DNS? is it a scraper?).

| Rank | Source | Needs key? | Measured yield | When it fails | Citation |
|---|---|---|---|---|---|
| 1 | **crt.sh** (CT) | No | **~140 subdomains (90 live)** — highest-yield source | 500-result default truncation on cert-heavy orgs; includes expired certs, internal-CA certs, per-LB-instance certs → noise | [astrae.us 2026-06-24](https://astrae.us/blog/subdomain-enumeration-free-sources); [EdgeIQ 2026-04-27](https://edgeiqlabs.com/blog/subdomain-enumeration-techniques-2026) ("fastest, most comprehensive way to find subdomains"); [massdns ct.py](https://github.com/blechschmidt/massdns#reconnaissance-by-brute-forcing-subdomains) |
| 2 | **certspotter** (CT, SSLMate) | Optional token (raises limit) | No published number; run as the **second CT aggregator** specifically to cover crt.sh truncation | Truncates at 500 for non-authenticated accounts; fewer historical certs than crt.sh | [astrae.us](https://astrae.us/blog/subdomain-enumeration-free-sources) ("crt.sh … raised past the default 500-result truncation … plus certspotter"); subfinder ships a `certspotter` source ([pkg/subscraping/sources/certspotter](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/certspotter)) |
| 3 | **Passive DNS w/ key** — SecurityTrails / Chaos / VirusTotal / DNSDB | **Yes** (closed to new free signups for SecurityTrails since ~2024) | **~70 subdomains, 25 of which CT missed** | Free tier effectively closed for new users (SecurityTrails, acquired by Recorded Future 2022); keyless = no tier-3 coverage at all | [astrae.us](https://astrae.us/blog/subdomain-enumeration-free-sources); subfinder sources [`securitytrails`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/securitytrails), [`chaos`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/chaos), [`virustotal`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/virustotal), [`dnsdb`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/dnsdb) |
| 4 | **AlienVault OTX** (passive DNS) | No | No published number; subfinder ships it as a default source | Free endpoint is throttled/occasionally returns empty; heavy historical noise from 2010s OTX pulses | subfinder [`alienvault`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/alienvault); [Amass source list](https://github.com/owasp-amass/amass#information-gathering-techniques-used) |
| 5 | **BufferOver / RunDNS** (`bufferover.run`) | No (DNS-based `dns.bufferover.run`) | No published number | DNS-based, so **wildcard/poisoning sensitive**; returns the raw `IP,domain` pairs, so it doubles as a passive-DNS source | subfinder [`bufferover`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/bufferover) |
| 6 | **urlscan.io** | Optional token | No published number | Only finds hosts someone *scanned*, i.e. already-interesting hosts — very low coverage of long-tail dev hosts; API is rate-limited without a key | subfinder [`urlscan`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/urlscan) |
| 7 | **Wayback CDX** (`waybackarchive`) | No | No published number | Finds only hosts that were **linked from a crawled page**; misses anything never linked. Still worth running — it is one of the few sources that surfaces *historical* hosts, which is exactly the dangling-DNS surface | subfinder [`waybackarchive`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/waybackarchive); [Amass "Web Archives" row](https://github.com/owasp-amass/amass#information-gathering-techniques-used) |
| 8 | **HackerTarget hostsearch** | No (key raises quota) | No published number | Hard daily quota; **the result set is small** — it is a convenience aggregator, not a deep index. Cheap to call, low payoff | subfinder [`hackertarget`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/hackertarget) |
| 9 | **Anubis (AnubisDB)** | No | No published number | Small index, low update frequency; mostly a red-team/infostealer-domain corpus, weak on "real" corporate subdomains | subfinder [`anubis`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/anubis); [Amass "AnubisDB"](https://github.com/owasp-amass/amass#information-gathering-techniques-used) |
| 10 | **Riddler** | No (upstream token) | No published number | Search-engine-derived, so it mostly re-surfaces what SEO already indexed; subfinder ships it as a default source | subfinder [`riddler`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/riddler) |
| 11 | **RapidDNS** | No | No published number | Scraper with a soft-blockable UI; high duplicate/noise rate; results overlap almost entirely with passive DNS. **Treat as low-confidence** | subfinder [`rapiddns`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/rapiddns) |
| 12 | **dnsdumpster** | No (web UI; subfinder source) | No published number | *"Free browser-based search with a smaller index than the commercial providers, and quotas that have shifted a few times over the years. Treat the limits as subject to change."* — quota-unstable, index-small | [astrae.us](https://astrae.us/blog/subdomain-enumeration-free-sources); subfinder [`dnsdumpster`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/dnsdumpster) |
| 13 | **whoisxmlapi** | **Yes** | No published number | Paid API; subfinder source exists but requires a paid key; useful only for the WHOIS/WHOISXML "Reverse WHOIS" pivot | subfinder [`whoisxmlapi`](https://github.com/projectdiscovery/subfinder/tree/dev/pkg/subscraping/sources/whoisxmlapi); [Amass WHOIS row](https://github.com/owasp-amass/amass#information-gathering-techniques-used) |
| 14 | **WhoisFreaks** | Yes | No published number | Same tier as whoisxmlapi but weaker integration with the mainstream Go toolchain | [Amass WHOIS row](https://github.com/owasp-amass/amass#information-gathering-techniques-used) |
| 15 | **BgpView** | No | **0 subdomains** — it is a **routing/ASN** source, not a subdomain source | Wrong tool for the job. Use it for **ASN/prefix discovery** (`dnsx -asn` / `-ptr` over an ASN) which then *produces* names via PTR, not for direct enumeration | [Amass "Routing" row](https://github.com/owasp-amass/amass#information-gathering-techniques-used) (lists BGPTools, BGPView, ASNLookup as routing sources) |
| 16 | **Cloudflare DNS** | No | **0 subdomains** — it is a **resolver**, not a source | Same category error as BgpView. It belongs in the *transport* tier (DoH) — see §6 | [Cloudflare DoH docs](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) |
| 17 | **OAST / interact.sh** | Yes (PD account) | **0 subdomains** — it is an **out-of-band callback** service, not a source | Use it for *confirming* SSRF/RCE/LFI and **second-order takeover** callbacks, not for enumeration. It is the natural companion to a takeover checker because it proves the callback reaches *your* server | ProjectDiscovery interactsh |
| 18 | **"subdomains-top1million"** | — | **not a source** — it is a **wordlist** | Belongs to the brute-force tier. Pair it with wildcard detection or it is pure noise (see §5) | [massdns README](https://github.com/blechschmidt/massdns#reconnaissance-by-brute-forcing-subdomains) (Assetnote 9M list, Haddix 1M list) |

**Bottom line:** two CT aggregators + one keyed passive-DNS provider + brute force + a search-engine sweep is the 2026 recipe that measurably works (151 live subdomains vs 47 in the org's own dashboard, [astrae.us](https://astrae.us/blog/subdomain-enumeration-free-sources)). Everything else is best-effort.

---

## 5. Permutation (alterx vs gotator vs dnsgen) and wildcard DNS

### 5.1 The 2026 state of the three tools

| Tool | Language / maintainer | Model | Status 2026 |
|---|---|---|---|
| **alterx** | Go, ProjectDiscovery | **DSL patterns** over `{{sub}}`/`{{word}}`/`{{number}}`/`{{region}}` variables, with a **user-editable payload file** and **pattern mining** (Go port of [Regulator](https://github.com/cramppet/regulator)) | Actively maintained; the de-facto default. [README](https://github.com/projectdiscovery/alterx) |
| **gotator** | Go, community | Fixed prefix list + depth 1–3 + numeric ±N expansion + `-md`/`-adv`/`-mindup` | Stable, low activity, but feature-rich for legacy-style mutation. [README](https://github.com/Josue87/gotator) |
| **dnsgen** | Go, ProjectAnte | Wordlist-driven random generation | Listed by alterx as a peer alternative; community-maintained, low activity. [alterx "similar open-source projects" list](https://github.com/projectdiscovery/alterx#readme) |

alterx's own README states the design thesis: *"Almost all popular subdomain permutation tools have hardcoded patterns and when such tools are run they create wordlist which contain subdomains in Millions and this decreases the feasibility of bruteforcing them with tools like dnsx. There is no actual convention to name subdomains… with `alterx` it is possible to create patterns based on results from `passive subdomain enumeration` results which increases probability of finding a subdomain."* ([alterx](https://github.com/projectdiscovery/alterx#why-alterx--))

### 5.2 Measured data on what actually pays off

**The single published measurement** is alterx's own example: `chaos -d tesla.com | alterx | dnsx` produced **8,312 permutations → 10 new valid subdomains** ([alterx README](https://github.com/projectdiscovery/alterx#examples)). That is a **0.12% hit rate**, and — crucially — **all 10 hits were environment-token permutations**:

```
auth-global-stage.tesla.com     digitalassets-stage.tesla.com   kronos-dev.tesla.com
auth-stage.tesla.com            errlog-stage.tesla.com          mfa-stage.tesla.com
paymentrecon-stage.tesla.com    sso-dev.tesla.com               shop-stage.tesla.com
www-uat-dev.tesla.com
```

**Reading of that result:**
- `-stage`, `-dev`, `-uat` → **8 of 10 hits**. Environment tokens are the single highest-yield operator class.
- `www-uat-dev` → **compound tokens** (uat + dev stacked) hit. The `-` separator beats the `.` separator for these.
- **Zero** hits came from the `number` payload, and **zero** from the `region` payload in this run.
- The `-enrich` variant (using the discovered subdomains themselves as additional words) exploded the candidate count to **662,010 permutations** for the same input — i.e. enrichment raises recall but destroys the signal-to-noise ratio unless you cap it.

**There is no published head-to-head benchmark of alterx vs gotator vs dnsgen on real bug-bounty targets.** I am not going to invent one. What can be said with evidence:
- alterx's shipped `permutations.yaml` encodes the operator set that its author found useful: 8 patterns × `{word ~120, number ~28, region 6}` payloads, where the `word` payload list is dominated by **environment/version/lifecycle tokens**: `dev, dev2, stage, staging, test, qa, prod, beta, v1, v2, api, origin, raw, admin, internal, private, public, dmz, lab, local, live, legacy, backup, engineering, build, builds` ([permutations.yaml](https://github.com/projectdiscovery/alterx/blob/main/permutations.yaml)).
- gotator's equivalent `-prefixes` list is the same idea, hardcoded: `1rer, 2, admin, api, app, bbs, blog, cdn, cloud, demo, dev, dev2, email, forum, ftp, gov, host, m, mail, mail2, mx1, mysql, news, ns, ns1, owa, portal, pre, pro, prod, prueba, qa, remote, secure, server, shop, smtp, store, support, test, tty, vpn, vps, web, ww1, ww42, www, www2` ([gotator README](https://github.com/Josue87/gotator#-features)). Note gotator has **no `uat`** and **no `staging`** in its default list — a concrete reason to prefer alterx.
- gotator's `-numbers N` is the one operator with a distinctive mechanic: it expands numeric labels ±N (`dev1` → `dev0..dev4` with `-numbers 3`), i.e. it targets the **`-1`/`-2`/`-3` cluster** directly. alterx's `number` payload is a fixed list (`1..10, 18, 20..24, 2017..2024`).
- **Region codes** (e.g. `us-east-1`, `eu-central-1`) are in alterx's payload list and pattern `{{region}}.{{sub}}.{{suffix}}` — but they only pay off where the org actually publishes per-region hostnames, and they produced **0 hits** on the one published measurement.
- Independent practitioner guidance converges on the same operator classes: environment markers (`dev, staging, test, prod, qa, uat`), tool names (`admin, crm, erp, portal, dashboard`), API/version markers (`api, v1, v2, beta, legacy`), lifecycle markers (`internal, backup, old, archive`) and service-specific names (`mail, ftp, ssh, vpn, jira, confluence`) ([EdgeIQ, 2026-04-27](https://edgeiqlabs.com/blog/subdomain-enumeration-techniques-2026)).

**Recommendation:** implement permutation as a **two-tier** stage. Tier 1 = alterx's 8 default patterns × the environment/version token subset (dev, staging, uat, qa, test, prod, beta, stage, v1, v2, internal, admin, legacy, backup) over the *already-passive-discovered* labels. Tier 2 = numeric ±2 and region codes, only for hosts that look like regional deployments. Cap the candidate list (alterx's own `-limit` / `-es` flags) so the DNS query volume stays inside a budget.

### 5.3 Wildcard DNS — the 88-of-104 problem

**The problem:** if the apex has a wildcard (`*.example.com → <some IP>`), *every* candidate resolves and every candidate looks "alive". A scanner that reports "resolves" as "alive" will mark 88 of 104 permutations alive.

**Best-practice detection, in order of cost:**

**(a) Statistical thresholding (cheapest, ~0 extra queries).** This is what `dnsx` does: *"it keeps track of how many subdomains point to an IP and if the count of the subdomains increase beyond a certain threshold, it will check for wildcards on all the levels of the hosts for that IP iteratively."* The threshold is `-wt, --wildcard-threshold int` — **default 5** ([dnsx README](https://github.com/projectdiscovery/dnsx#wildcard-filtering)). Once ≥5 candidates resolve to the same IP, `dnsx` re-probes that IP's host levels to find the wildcard root rather than reporting the hosts. `dnsx -auto-wildcard` does this **across multiple registrable roots in one run** (and is mutually exclusive with `-wd`). This alone kills most of the 88/104 noise and requires **no extra DNS queries**.

**(b) Active signature probing (3–20 extra queries).** Query *random, guaranteed-nonexistent* labels under the apex and compare the answer **set**:
```bash
for l in $(head -c 40 /dev/urandom | base64 | tr -dc 'a-z0-9' | head -c 16); do
  dig +short A "$l.example.com"; dig +short CNAME "$l.example.com"
done
```
If every random label resolves, the apex is wildcard. The wildcard **signature** is the tuple `(CNAME set, A/AAAA set)` — store it, and treat any candidate whose answer set is *equal to or a superset of* the wildcard signature as wildcard-suspect. `dnsx -wd example.com` does manual per-domain wildcard filtering (JSON output recommended) ([dnsx](https://github.com/projectdiscovery/dnsx#wildcard-filtering)).

**(c) massdns + puredns (bulk, for wordlist brute force).** `puredns` is the reference implementation ([puredns README](https://github.com/d3mondev/puredns#how-it-works)):
1. **Mass resolve** all candidates with `massdns` against a pool of public resolvers (massdns *"is capable of resolving over 350,000 names per second using publicly available resolvers"* — [massdns](https://github.com/blechschmidt/massdns)).
2. **Wildcard detection**: puredns uses the massdns output as a cache to extract all wildcard subdomain roots, *"Circumvent DNS load-balancing during wildcard detection"*.
3. **Validation**: re-resolve the survivors against **trusted** resolvers (default `8.8.8.8` / `8.8.4.4`) *"at a slower pace to avoid hitting any rate limiting on the trusted resolvers"*, to filter DNS poisoning.
It can emit three artefacts: clean domains, wildcard roots, and the raw massdns output ([puredns](https://github.com/d3mondev/puredns#usage)).

**Limits of the puredns/massdns approach (read before adopting):**
- **DNS load-balancing defeats exact-match comparison.** puredns's FAQ: *"The most likely cause is DNS load-balancing - sometimes, you'll get different IP addresses for each unique DNS query made. It can make it very hard to detect wildcard subdomains by comparing their DNS records."* The default `--wildcard-tests` is **3**, *"which is very low"*; the author has seen domains needing **>50 queries** to return stable results. Fix: raise `--wildcard-tests` (e.g. 20–50) and compare **sets**, not single answers.
- **massdns itself does not do wildcard detection** — *"Add wildcard detection for reconnaissance"* is still an open item in the massdns [TODO list](https://github.com/blechschmidt/massdns#todo). It also warns the bundled resolver list *"is currently outdated with a large share of resolvers being dysfunctional"* and *"the provided resolvers are not guaranteed to be trustworthy"*.
- **Public-resolver poisoning** causes *missed* subdomains: *"If your public resolvers provide incorrect information to puredns… some subdomains can be missed as they will get filtered out. Hint: Avoid resolvers from countries that censor the internet, like China."* ([puredns FAQ](https://github.com/d3mondev/puredns#faq))
- **Wildcard is multi-level.** `*.example.com` and `*.dev.example.com` can coexist; a single apex-level probe will miss the second. `dnsx`'s iterative per-level check and puredns' per-root extraction both handle this; a naive `dig randomlabel.example.com` does not.
- **A wildcard that returns a *distinct* answer per request** (some WAFs) cannot be detected by set comparison at all — only by "does a random label resolve at all".
- **Do not confuse a wildcard with a catch-all CNAME to a live provider.** `*.example.com → customer.acme-saas.com` is not a *vulnerability*, but it is still a takeover-*adjacent* condition (if the SaaS account dies, every wildcard becomes a takeover). `puredns` surfaces wildcard roots separately from valid domains for exactly this reason ([puredns `--write-wildcards`](https://github.com/d3mondev/puredns#usage)).

**Concrete recommendation for this scanner:** implement (a) `dnsx`-style IP-frequency thresholding + (b) 10 random-label signature probing at the apex **and at each discovered level**, and gate the "alive" verdict on *not* matching the wildcard signature. Reserve (c) puredns/massdns for the brute-force stage only — it is overkill for a candidate list of a few thousand and its rate-limit profile is hostile to shared infrastructure.

---

## 6. DNS over HTTPS / DNS over TLS for a scanner

### 6.1 Acceptable resolvers

| Resolver | Endpoint | Protocol | Notes |
|---|---|---|---|
| Google Public DNS | `https://dns.google/dns-query` (RFC 8484, GET+POST) and `https://dns.google/resolve?` (JSON API, GET only) | DoH | *"Google Public DNS does not support insecure `http:` URLs for API calls."* ([Google DoH docs](https://developers.google.com/speed/public-dns/docs/doh)) |
| Cloudflare 1.1.1.1 | `https://cloudflare-dns.com/dns-query` | DoH (HTTP/2, HTTP/3) | *"DoH sends DNS traffic over port 443 … they are difficult to distinguish from other HTTPS traffic"* ([Cloudflare DoH docs](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)) |
| Quad9 | `https://dns.quad9.net/dns-query` | DoH | One of the three `dnsx` defaults ([dnsx notes](https://github.com/projectdiscovery/dnsx#notes)) |
| Google / Cloudflare / Quad9 | `tls://dns.google`, `tls://1.1.1.1` | **DoT** | `retryabledns` supports `doh` and `dot` resolver prefixes alongside `udp`/`tcp` ([retryabledns](https://github.com/projectdiscovery/retryabledns#features)) |
| Local unbound | `127.0.0.1:53` | UDP/TCP | massdns's recommendation for authenticity: *"If the authenticity of results is highly essential, you should not rely on the included resolver list. Instead, set up a local unbound resolver"* ([massdns "Result authenticity"](https://github.com/blechschmidt/massdns#result-authenticity)) |

**Two-resolver quorum is mandatory for takeover detection.** NXDOMAIN is the signal for the 4 `nxdomain: true` entries and the strongest signal for the rest — and a *single* resolver can be wrong (poisoning, stale negative cache, aggressive NXDOMAIN on a subdomain wildcard). Rule: **a name is NXDOMAIN only if ≥2 independent resolvers agree**, and log which resolvers answered so a finding is auditable. `puredns` does exactly this in its validation phase ([puredns](https://github.com/d3mondev/puredns#how-it-works)).

### 6.2 Rate-limit reality of public resolvers

- **Google DoH documents 429 as a normal outcome**: *"429 Too Many Requests — The client has sent too many requests in a given amount of time. Clients should stop sending requests until the time specified in the Retry-After header."* It also documents 413 (POST >512 bytes), 414 (GET header too long), 501/502 and advises falling back to another DoH service or to plain UDP/TCP on 8.8.8.8 ([Google DoH docs](https://developers.google.com/speed/public-dns/docs/doh)).
- **massdns's own warning is the key operational fact**: *"Please note that the usage of MassDNS may cause a significant load on the used resolvers and result in abuse complaints being sent to your ISP. Also note that the provided resolvers are not guaranteed to be trustworthy."* It offers `--rand-src-ipv6` for rate-limit evasion — which is **exactly the behaviour that gets an ASN blocked**. A scanner must not use that trick ([massdns](https://github.com/blechschmidt/massdns#rate-limiting-evasion)).
- **puredns's trusted-resolver budget**: validation is *"done at a slower pace to avoid hitting any rate limiting on the trusted resolvers"*, tunable with `--rate-limit-trusted`; the trusted set defaults to `8.8.8.8` + `8.8.4.4` ([puredns](https://github.com/d3mondev/puredns#how-it-works)).
- **Practical numbers.** massdns can push >350k names/sec against public resolvers — that is a **UDP/53 flood**, it is what gets your egress IP rate-limited or blocked, and it is unusable on a shared host. For a scanner doing takeover checks on a few thousand candidates, the sane profile is:
  - **DoH over HTTP/2 with keep-alive**, moderate concurrency (16–64), a **per-resolver token bucket** of ~10–30 qps per resolver, and a pool of 4–8 resolvers (Google + Cloudflare + Quad9 + a couple of independent ones).
  - **UDP/53 for the bulk resolve stage only**, at a low rate, with `--retry`/`--resolve-count` tuned.
  - `dnsx` exposes `-rl, --rate-limit` (requests/sec, **disabled by default**) and `-t, --threads` (**default 100**) — set `-rl` explicitly; 100 threads with no rate limit is a self-DoS against 8.8.8.8 ([dnsx](https://github.com/projectdiscovery/dnsx#help-menu)).
  - `subfinder` exposes `-rl` and per-provider `-rls "hackertarget=10/s,shodan=15/s"` — the per-provider rate-limit syntax is the right pattern to copy for per-source budgets ([subfinder](https://github.com/projectdiscovery/subfinder#usage)).
- **Why DoH specifically helps this scanner:** it survives networks that block or hijack UDP/53 (many corporate VPNs — see the dnsx issue about Mullvad dropping DNS/UDP traffic, [dnsx MULLVAD.md](https://github.com/projectdiscovery/dnsx/blob/master/MULLVAD.md)), it is harder for an on-path observer to tamper with (relevant because *DNS answers decide whether a takeover is reported*), and it uses the same port as your HTTP crawl traffic so it shares no new egress path.

---

## 7. Amass v5 — what changed and what it means here

- **v5.0.0 (2025-08-03)** was a full rewrite onto the **OAM (Open Asset Model)** + **asset-db** data model: *"removed the subs and emails subcommands"*, *"renamed enum and added amass executables"*, *"output is now JSON"*, *"separated the enumeration client subcommand"*, and it added the **TXT record service-discovery handler** and the **DNS TXT SD plugin** ([v5.0.0 changelog](https://github.com/owasp-amass/amass/releases/tag/v5.0.0)).
- **v5.0.1 (2025-09-04)** — dependency updates only ([v5.0.1](https://github.com/owasp-amass/amass/releases/tag/v5.0.1)).
- **v5.1.1 (2026-04-07)** — *"Uses the new Asset Database that includes schema changes impacting performance"*, plus **the engine REST API server package**, a *"durable backlog + bounded in-memory work queue"*, and *"enhanced the dynamic scope expansion rules"* ([v5.1.1](https://github.com/owasp-amass/amass/releases/tag/v5.1.1)).
- **Wildcard handling was reworked** — the v5 changelog contains both *"enabled the wildcard detection"* and *"disabled wildcard detection"* commits, i.e. wildcard behaviour is now configurable in the v5 engine rather than implicit.
- The **source list is enormous and stable**: APIs (360PassiveDNS, Ahrefs, AnubisDB, BeVigil, BinaryEdge, BufferOver, BuiltWith, C99, Chaos, CIRCL, DNSDB, DNSRepo, Deepinfo, Detectify, FOFA, FullHunt, GitHub, GitLab, GrepApp, Greynoise, HackerTarget, Hunter, IntelX, LeakIX, Maltiverse, Mnemonic, Netlas, Pastebin, PassiveTotal, PentestTools, Pulsedive, Quake, SOCRadar, Searchcode, Shodan, Spamhaus, Sublist3rAPI, SubdomainCenter, ThreatBook, ThreatMiner, URLScan, VirusTotal, Yandex, ZETAlytics, ZoomEye), Certificates (Censys, CertCentral, CertSpotter, Crtsh, Digitorus, FacebookCT), DNS (brute force, reverse DNS, NSEC walking, zone transfers, FQDN alterations/permutations, FQDN similarity guessing), Routing (ASNLookup, BGPTools, BGPView, BigDataCloud, IPdata, IPinfo, RADb, Robtex, ShadowServer, TeamCymru), Scraping (AbuseIPDB, DNSDumpster, DNSHistory, DNSSpy, HackerOne, RapidDNS, Riddler, SiteDossier, …), Web Archives (Arquivo, CommonCrawl, HAW, PublicWWW, Wayback), WHOIS (AlienVault, DNSlytics, ONYPHE, SecurityTrails, SpyOnWeb, WhoisXMLAPI) ([Amass README](https://github.com/owasp-amass/amass#information-gathering-techniques-used)).
- **For this scanner's purposes the important bits are:** (i) Amass v5 is now a **client + engine + REST API** rather than a single binary, which makes it an expensive dependency for a Go scanner that already has its own enumeration stage; (ii) its **DNS technique list already covers everything in §3** (brute force, reverse DNS, NSEC walking, zone transfers, FQDN alterations/permutations) — use it as a *checklist* rather than a dependency; (iii) its **permutation and wildcard logic is now in the engine**, so do not assume `amass enum` is a drop-in.

---

## 8. Tooling landscape for takeover detection in 2026

| Tool | Type | Signature count | Notable properties |
|---|---|---|---|
| **can-i-take-over-xyz** | fingerprint DB | **76** services | The de-facto reference; machine-readable `fingerprints.json`; `cicd_pass` freshness flag; `nxdomain`/`http_status`/`cname[]` fields |
| **nuclei-templates** `http/takeovers` + `dns/` | templates | **73 + 2** | Covers services the DB marks "not vulnerable" (GoDaddy parked, Wasabi, Worksites, Redirect.pizza, GreatPages, Softr, Framer, GitBook, Squadcast, Better Stack…); `Host != ip` guard; negative matchers |
| **DNS Reaper** | Python CLI + Docker | **~50** signature files incl. 5 generic heuristics | Fastest to scan (README: *"~50 subdomains per second… most organisations can scan their entire DNS estate in less than 10 seconds"*); can pull the estate **from the DNS provider** (AWS Route 53, Cloudflare, Azure, DigitalOcean, GoDaddy, Google Cloud, SecurityTrails, ProjectDiscovery) instead of a domain list; `--pipeline` exits non-zero on detection for CI/CD gating ([README](https://github.com/punk-security/dnsReaper)) |
| **BadDNS** | Python | auto-syncs from nuclei + DNS Reaper via CI | The only tool that covers **NS / MX / TXT / references / NSEC / zone transfer** as well as CNAME; the `references` module hunts **second-order** takeovers (hostile domains referenced from the target's HTML, **CSP** and **CORS** headers, and client-side JS/CSS) ([HNS 2025-02-03](https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/)) |
| **subjack** | Go | small, static | Effectively **superseded** — the upstream repo is unmaintained-as-a-signature-source (last content push 2026 but signature set frozen); its role is now taken by DNS Reaper / BadDNS / nuclei ([haccer/subjack](https://github.com/haccer/subjack), 2.1k★, pkg.go.dev archived doc page) |
| **`dangle`** | — | — | **There is no public tool named `dangle` for takeover detection as of 2026-10-21.** GitHub repo-name search for `dangle` returns only unrelated projects (AngularJS D3 directives, a Rust crate, an ML model, a DNS monitor named `dangled`). The closest real matches are **[DNS-Dangle](https://github.com/jeffkraken/DNS-Dangle)** (checks CT logs + probes for takeover) and the 2026 wave of new tools: `subtake` (30+ services, CNAME-chain resolution + HTTP body probing), `dns-hygiene-checker`, `deckard` (Go, dangling-DNS monitoring), `HostageLVX` (Go, multi-cloud CNAME verification), `dns-sentinel` (DNS/email auditor incl. takeover + wildcards + AXFR), `DNSResolver` (bulk resolver), `Silkfang`. **Treat "dangle" as either a mis-remembering of DNS-Dangle or a very new/unindexed project — verify before depending on it.** |
| **2026 newcomers worth copying from** | Go/Rust/Python | — | `subtake` (registry of 30+ services, resolves the **CNAME chain** then confirms by body), `HostageLVX` (native multi-cloud CNAME verification), `deckard` (continuous monitoring + Alertmanager), `dns-sentinel` (SPF/DMARC/DKIM/MX/CAA/DNSSEC-via-DoH + takeover + wildcard + AXFR in one zero-dependency tool) |

---

## 9. Recommendations mapped to concrete implementation

| # | Addition | Why (evidence) | Where it goes in the pipeline |
|---|---|---|---|
| 1 | **In-process takeover matcher** over `fingerprints.json` + nuclei `http/takeovers` | 76 services + 73 templates; machine-readable; no key required; `nxdomain`/`http_status`/`cicd_pass` semantics (§1) | Post-enumeration, pre-probe: resolve the **full CNAME chain**, suffix-match `cname[]`, then HTTP-probe with the `Host != ip` guard + body regex + status + negatives |
| 2 | **Wildcard gate before any "alive" verdict** | `dnsx -wt 5` IP-frequency thresholding + 10 random-label signature probes at each level; massdns/puredns limits (§5.3) | Immediately after resolution, before probing — this is the 88/104 fix |
| 3 | **DNS record pivots**: TXT (SPF include chain + DKIM selectors + verify tokens), MX, CAA, NS, SOA, AXFR | All apex-level, all in scope; `dnsx -recon` does them in one pass; Amass v5 added a TXT handler (§3) | Alongside enumeration, feeding the host candidate set |
| 4 | **Two-resolver NXDOMAIN quorum over DoH** | NXDOMAIN *is* the takeover signal; Google DoH 429 semantics; puredns validation model (§6) | Inside the resolver layer |
| 5 | **Passive source tiering**: crt.sh + certspotter + one keyed passive DNS; demote RapidDNS/Riddler/dnsdumpster; drop BgpView/Cloudflare-DNS/OAST from the "sources" list | Measured: CT ~140, passive DNS ~70 (25 CT-missed), brute ~20, Censys 10, Google 8 (§4) | Enumeration stage |
| 6 | **Seeded permutation** (alterx-style patterns, env/version token subset, ±2 numbers, region codes as tier 2) | tesla.com: 8,312 perms → 10 valid, **all** env-token hits; gotator's default list lacks `uat`/`staging` (§5.2) | Between passive and brute |
| 7 | **Second-order takeover hunting** from JS/CSP/CORS/CNAME references | BadDNS `references` module: hostile domains referenced from the target's HTML, **CSP** and **CORS** headers, and client-side JS/CSS ([HNS](https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/)) | In the JS-aware crawl stage — this is where your scanner is uniquely positioned |
| 8 | **Refreshable fingerprint DB + 2025-26 delta** | Short.io fingerprint changed under our feet in Oct 2026; Azure cloudapp.net and S3 regional endpoints are now Not Vulnerable; Cargo Collective gained CNAMEs; Solace Cloud/knowledgebase.com/st0pl1ght are brand new (§1.3, §1.4, §2.2) | Asset/CI layer — pin a DB revision, stamp every finding with `cicd_pass` + revision date |

---

## Sources

**Primary databases & templates**
- [can-i-take-over-xyz README (all entries table)](https://github.com/EdOverflow/can-i-take-over-xyz/blob/master/README.md) · [`fingerprints.json`](https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json)
- [nuclei-templates `http/takeovers`](https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers) · [`dns/` templates](https://github.com/projectdiscovery/nuclei-templates/tree/main/dns)
- [can-i-take-over-xyz issues: #465 (Azure cloudapp.net)](https://github.com/EdOverflow/can-i-take-over-xyz/issues/465) · [#467 (Pantheon)](https://github.com/EdOverflow/can-i-take-over-xyz/issues/467) · [#470 (knowledgebase.com)](https://github.com/EdOverflow/can-i-take-over-xyz/issues/470) · [#471 (st0pl1ght)](https://github.com/EdOverflow/can-i-take-over-xyz/issues/471) · [#475/#488 (Short.io)](https://github.com/EdOverflow/can-i-take-over-xyz/issues/475) · [#481/#489 (Solace Cloud)](https://github.com/EdOverflow/can-i-take-over-xyz/issues/481) · [#463 (Lovable)](https://github.com/EdOverflow/can-i-take-over-xyz/pull/463) · [#472 (S3 regional namespace)](https://github.com/EdOverflow/can-i-take-over-xyz/pull/472) · [#486 (Cargo Collective CNAMEs)](https://github.com/EdOverflow/can-i-take-over-xyz/pull/486)
- [DNS Reaper](https://github.com/punk-security/dnsReaper) · [BadDNS](https://github.com/blacklanternsecurity/baddns) · [subjack](https://github.com/haccer/subjack) · [DNS-Dangle](https://github.com/jeffkraken/DNS-Dangle)

**Tooling**
- [dnsx](https://github.com/projectdiscovery/dnsx) · [subfinder](https://github.com/projectdiscovery/subfinder) · [alterx](https://github.com/projectdiscovery/alterx) · [alterx `permutations.yaml`](https://github.com/projectdiscovery/alterx/blob/main/permutations.yaml) · [gotator](https://github.com/Josue87/gotator) · [puredns](https://github.com/d3mondev/puredns) · [massdns](https://github.com/blechschmidt/massdns) · [retryabledns](https://github.com/projectdiscovery/retryabledns) · [shuffledns](https://github.com/projectdiscovery/shuffledns)
- [OWASP Amass README (source taxonomy)](https://github.com/owasp-amass/amass) · [Amass v5.0.0](https://github.com/owasp-amass/amass/releases/tag/v5.0.0) · [Amass v5.1.1](https://github.com/owasp-amass/amass/releases/tag/v5.1.1)

**Measured yield & practice**
- [astrae.us — Subdomain Enumeration: 5 Free Sources That Actually Find Subdomains (2026-06-24)](https://astrae.us/blog/subdomain-enumeration-free-sources) — the ~140/~70/~20/10/8 yield measurement, the SecurityTrails free-tier closure, the crt.sh 500-result truncation, the Censys free-tier change, the "subfinder is passive-only" correction
- [EdgeIQ Labs — Subdomain Enumeration: The 5 Techniques That Actually Work in 2026 (2026-04-27)](https://edgeiqlabs.com/blog/subdomain-enumeration-techniques-2026) — permutation operator classes, CT permanence, DNS-record pivots
- [Help Net Security — BadDNS (2025-02-03)](https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/) — the "no single entity maintains a signature database" problem, the NS/MX/TXT/references/NSEC/zonetransfer modules, the signature auto-sync from nuclei + DNS Reaper
- [underemployed — Securing GitHub Pages: Preventing Domain Takeovers](https://underemployed.github.io/blogs/github-domain-ownership) · [filipmikina — GitHub Pages Domain Hijacking post-mortem](https://filipmikina.com/blog/stolen-github-page) — GitHub domain-verification mitigation
- [AWS — Introducing account-regional namespaces for Amazon S3 general-purpose buckets](https://aws.amazon.com/blogs/aws/introducing-account-regional-namespaces-for-amazon-s3-general-purpose-buckets/) · [AWS — Continuously enhancing domain security on Amazon CloudFront](https://aws.amazon.com/blogs/networking-and-content-delivery/continually-enhancing-domain-security-on-amazon-cloudfront/) · [Microsoft — Azure subdomain takeover docs](https://docs.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover) · [cystack — Subdomain Takeover Chapter Two: Azure Services](https://cystack.net/research/subdomain-takeover-chapter-two-azure-services/)

**DNS transport**
- [Google Public DNS — DNS over HTTPS](https://developers.google.com/speed/public-dns/docs/doh) (endpoints, 429/Retry-After semantics, error codes) · [Cloudflare 1.1.1.1 — DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) · [RFC 8484](https://tools.ietf.org/html/rfc8484) · [RFC 8467 (EDNS padding)](https://datatracker.ietf.org/doc/html/rfc8467)

**SPF / mail**
- [WintelGuy SPF Lookup (recursive)](https://wintelguy.com/spf-lookup.pl) · [JSsec SPF Record Tree Viewer](https://jssec.com/tools/spf-tree) · [DNSai SPF Analyzer](https://dnsai.com/spf-analyzer/) · [MailTester — SPF include chain recursion limit](https://mailtester.com/blog/fix-spf-include-chain-recursion-limit-exceeded/) · [SenderReputation — SPF 10-lookup limit and `include` prevalence](https://senderreputation.org/blog/spf-10-dns-lookup-limit-permerror-flattening) · [RFC 7208 (SPF)](https://datatracker.ietf.org/doc/html/rfc7208)

**Newer takeover tooling (2026)**
- [subtake](https://github.com/HarshJolad/subtake) · [deckard](https://github.com/chainseer-xyz/deckard) · [HostageLVX](https://github.com/leviathan-offsec/HostageLVX) · [dns-sentinel](https://github.com/MrLouisWright/dns-sentinel) · [DNSResolver](https://github.com/incendiary/DNSResolver) · [Silkfang](https://github.com/sylhetyhackvenger/Silkfang) · [dns-hygiene-checker](https://github.com/CanuteTheGreat/dns-hygiene-checker)
