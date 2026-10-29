# 02 — Modern exposure paths: what a crawler should probe

*Written 2026-10-22. Every external claim carries a link to the primary source (framework
source, vendor doc, spec, template repo, or the write-up that measured it). Claims about
our own code cite `file:line`.*

## 0. What this file is for

The scanner's config probe today is **40 static paths per host**
(`internal/crawl/config_probe.go:8-48`). Every row below is a path that is *not* on that
list, or is on it in a form that does not fire. The file is a shopping list, ordered by
what the path actually leaks when it exists, not by how exotic it is.

Two rules for reading the table:

* **Severity hint = what the file leaks, given that it exists.** It is not a CVSS for the
  finding. A `/phpinfo.php` is a low-severity *bug* and a high-severity *recon gift*; the
  hint says which it is.
* **Every path is a GET.** Nothing here needs a POST, and nothing here needs
  authentication. That is the point: the paths a crawler should probe are the ones a
  stranger can fetch with a browser.

---

## 1. Next.js — the build directory is the attack surface

### 1.1 The client-side manifests (public, no auth, always served)

Next.js emits two client-side manifest files whose paths are deterministic once you know
the build id. From the build plugin source, the emitted paths are
`${CLIENT_STATIC_FILES_PATH}/${buildId}/_buildManifest.js` and
`${CLIENT_STATIC_FILES_PATH}/${buildId}/_ssgManifest.js`
([build-manifest-plugin.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/webpack/plugins/build-manifest-plugin.ts)),
and `CLIENT_STATIC_FILES_PATH` is `'static'`
([constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)).
Served under `/_next/static/`, that is:

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/_next/static/<buildId>/_buildManifest.js` | Next.js (Pages Router) | The **complete route table**: `self.__BUILD_MANIFEST` maps every page path to its chunk files, plus `sortedPages`, plus `__rewrites` and the static/dynamic router bloom filters | **High** | The build id is in the page HTML (`__NEXT_DATA__.buildId`) — no guessing needed. A published case: the manifest named a hidden `/_admin/board` whose chunk carried `guard: null`, and an unauthenticated request returned the real administrative submissions board ([mdk22 write-up](https://mdk22.github.io/patterns/build-manifest-route-disclosure/)). Real-world instance of the path shape: `/_next/static/Y7K7BuvlfV1iAwITHnY2v/_buildManifest.js` (from our own `gau-js.txt`) |
| `/_next/static/<buildId>/_ssgManifest.js` | Next.js (Pages Router) | `self.__SSG_MANIFEST` — the list of **statically pre-rendered route paths**, including per-user and per-record routes | **High** | Written by `writeClientSsgManifest` to `path.join(CLIENT_STATIC_FILES_PATH, buildId, '_ssgManifest.js')` and serialised as `self.__SSG_MANIFEST=[...]` ([build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts)). This is a **pre-rendered route index**, and it is how a scanner finds the SSG data paths that leak PII |
| `/_next/static/development/_buildManifest.js` | Next.js (dev server) | The same manifest on a **running dev server**, where `getBuildId()` returns the literal string `'development'` ([next-dev-server.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/server/dev/next-dev-server.ts)) | **High** | Dev servers are often internet-reachable. The dev build also ships `__nextjs_original-stack-frame` (§1.4) |
| `/_next/data/<buildId>/<route>.json` | Next.js (Pages Router SSG) | The **raw props** of a pre-rendered page as JSON — the same object `getStaticProps` returned, including fields the page never renders | **High** | The path is built as `path.posix.join('/_next/data', buildId, `${pagePath}.json`)` ([build-data-route.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/server/lib/router-utils/build-data-route.ts)). Measured case: appending `.json` to a username returned internal profile metadata including the internal userId UUID, no auth, CVSS 8.2 ([Faseel Research](https://www.faseel.app/research/nextjs-ssg-unauthenticated-pii-leak)). The route list comes from `_ssgManifest.js` — the two paths chain |

**Correction to a common assumption:** there is **no** `/_next/routes-manifest.json`.
`routes-manifest.json` is written to the *build directory* root — `path.join(distDir,
ROUTES_MANIFEST)` where `distDir` is `.next` ([build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts),
[constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)).
It is a **server-side** file. It only reaches the internet when the build directory
itself is served statically — which is its own finding (§1.2). The public route inventory
is the two `_buildManifest.js` / `_ssgManifest.js` files above.

### 1.2 The build directory, mis-served

The `.next/` directory is a build artifact, never meant to be web-reachable; a 200 on any
of these means the deploy served the wrong folder. The contents are pinned by Next.js's
own required-server-files list ([build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts)):

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/.next/prerender-manifest.json` | Next.js | `preview.previewModeSigningKey` and `preview.previewModeEncryptionKey` — the 64-hex keys that sign and encrypt the **preview-mode bypass cookie** | **Critical** | The keys let a stranger forge a valid preview cookie and read unpublished/draft content on demand ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/nextjs-build-output-secrets-exposed)). The field is `preview: __ApiPreviewProps` inside `PrerenderManifest` ([build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts)) |
| `/.next/required-server-files.json` | Next.js | The fully resolved `next.config`, **including the inlined `env: {}` block** — every server-side environment variable the build baked in | **Critical** | Written by `writeRequiredServerFilesManifest` as `{version, config: NextConfigRuntime, appDir, relativeAppDir, files[], ignore[]}` ([build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts)); the `env` block is the documented `next.config.js` inlining mechanism ([Next.js config docs](https://nextjs.org/docs/app/api-reference/config/next-config-js)) |
| `/.next/routes-manifest.json` | Next.js | The full route graph: `staticRoutes`, `dynamicRoutes`, `dataRoutes`, `redirects`, `rewrites` (before/after/fallback), `headers`, `i18n.locales`/`domains`, and the `rsc` header config | **High** | The `RoutesManifest` type is defined in full at [build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts). Rewrites frequently name internal hostnames |
| `/.next/server/server-reference-manifest.json` | Next.js (App Router) | The **Server Action id table** — `node[id].workers` and `edge[id].workers` maps for every registered Server Action | **High** | `SERVER_REFERENCE_MANIFEST = 'server-reference-manifest'`, and the required-server-files list names `server/server-reference-manifest.json` and `server/server-reference-manifest.js` ([constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts), [build/index.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts)). Server Action ids are what an App Router caller posts to |
| `/.next/server/middleware-manifest.json` | Next.js (App/Pages) | Every **middleware matcher** — `middleware` and `functions` maps, each with `page`, `matchers[].originalSource`, `matchers[].regexp`, `entrypoint`, `regions`, `env` | **Medium** | `MIDDLEWARE_MANIFEST = 'middleware-manifest.json'`, written into `SERVER_DIRECTORY` ([constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)); the manifest object is emitted by [middleware-plugin.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/webpack/plugins/middleware-plugin.ts). The matcher regexes are the **authorisation boundary** of the app, written down |
| `/.next/build-manifest.json` | Next.js | The entry→asset map for every page and API route | **Medium** | `BUILD_MANIFEST = 'build-manifest.json'` at the distDir root ([constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)) |
| `/.next/server/pages-manifest.json`, `/.next/server/app-paths-manifest.json` | Next.js | The Pages Router page list and the App Router route→file map | **Medium** | `PAGES_MANIFEST` and `APP_PATHS_MANIFEST`, both in `SERVER_DIRECTORY` ([constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)) |
| `/.next/BUILD_ID` | Next.js | The build id — the same value that keys every `/_next/static/<buildId>/` path | **Low** | `BUILD_ID_FILE = 'BUILD_ID'` ([constants.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)). Low severity by itself; it is the **key** to the two High rows above |

### 1.3 The Next.js config file

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/next.config.js`, `/next.config.mjs`, `/next.config.ts` | Next.js | The build configuration: `env` inlining rules, `images.remotePatterns`, `rewrites`/`redirects`/`headers` (which name internal origins), `experimental` flags, `basePath` | **Medium** | A dedicated template exists for exactly this path, matching on `nextConfig` + `module.exports =` ([nuclei `next-js-config-file`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/next-js-config-file.yaml)). Next.js supports `.js`, `.mjs` and `.ts` variants ([next.config.js docs](https://nextjs.org/docs/app/api-reference/config/next-config-js)) — probe all three |

### 1.4 The dev-server debug endpoints

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/__nextjs_original-stack-frame` | Next.js (dev) | The **original TypeScript/JavaScript source file** behind any compiled stack frame, reconstructed from the dev server's source maps | **Critical** | The endpoint takes a `webpack-internal://` file URL plus a compiled line/column and returns the original source context; a published tool walks the compiled line/column space to reconstruct whole files ([p80n-sec extractor](https://github.com/p80n-sec/nextjs-Stack-Frame-Extractor)). The path appears verbatim in the dev server's own middleware error handling ([next-dev-server.ts](https://github.com/vercel/next.js/blob/canary/packages/next/src/server/dev/next-dev-server.ts)) |
| `/__nextjs_source-map` | Next.js (dev) | The dev server's source map for a chunk, without needing to guess the filename | **Medium** | Same dev-server source as above; listed alongside `__nextjs_original-stack-frame` and `__nextjs_attach-nodejs-inspector` |
| `/_next/image?url=<attacker>` | Next.js | Not a file — an **SSRF surface**: the image optimiser fetches an arbitrary `url` server-side | **High** | A Cloudflare adapter for Open Next allowed unauthenticated users to proxy arbitrary remote content through `/_next/image`, CVSS 7.8, CVE-2025-6087 ([GHSA-rvpw-p7vw-wj3m](https://github.com/opennextjs/opennextjs-cloudflare/security/advisories/GHSA-rvpw-p7vw-wj3m)); a Plane deployment had the same class of issue via a `**` wildcard in `remotePatterns` ([GHSA-39gx-38xf-c348](https://github.com/makeplane/plane/security/advisories/GHSA-39gx-38xf-c348)) |

---

## 2. Vite / Vue / React SPA

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/.vite/manifest.json` | Vite (any framework using it) | The map from every **source file path** to its hashed output chunk, plus CSS and static-asset associations | **Medium** | `build.manifest` defaults to `false`; when `true` the path is `.vite/manifest.json` relative to `build.outDir` ([Vite build options](https://vite.dev/config/build-options)). A live example: Remix shipped `build/client/.vite/manifest.json` into the served directory ([remix-run/remix#8589](https://github.com/remix-run/remix/issues/8589)) — the file "contains information about source file structure" |
| `/vite.config.js`, `/vite.config.ts` | Vite | Plugins (many take an API key), `resolve.alias` (internal path mapping), `server.proxy` targets (internal hosts), `define` blocks (often inline a secret), `envPrefix`, `build.outDir` | **Medium** | Both filenames are on the standard discovery wordlist ([SecLists `common.txt`](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/asset-manifest.json` | Create React App | The entry point plus every chunk and CSS file of the build, and the build's own file list | **Low** | CRA's `npm run build` writes a `build/` directory containing `asset-manifest.json` alongside `index.html` and `static/js/main.<hash>.js` ([CRA deployment docs](https://create-react-app.dev/docs/deployment/)). CRA's own file list is the "production build" section of the same docs ([production build](https://create-react-app.dev/docs/production-build/)) |
| `/static/js/main.<hash>.js.map` | Create React App | The **entire pre-bundler source** of the app (see §3) | **High** | CRA ships maps unless `GENERATE_SOURCEMAP=false` is set ([SurfaceCheckr source-map write-up](https://surfacecheckr.com/learn/leaked-secrets/source-maps-production-security)). CRA is now deprecated in favour of a custom build ([react.dev](https://react.dev/link/cra)) |
| `/build/static/js/*.map` | Create React App (build/ as web root) | Same, when the `build/` directory is the document root | **High** | Same reference |
| `/env.js`, `/config.js`, `/config/env.js`, `/config/runtime-env.js` | React SPA (CRA-style) | The runtime config object: API base URLs, feature flags, and any key the build inlined | **Medium–High** | A dedicated template matches `REACT_APP_` in the body plus a JS/octet-stream content type ([nuclei `reactapp-env-js`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/reactapp-env-js.yaml)). Our probe list has `/env.js` and `/config.js` but **not** `/config/env.js` or `/config/runtime-env.js` |
| `/env.development.js`, `/env.production.js`, `/env.test.js`, `/env.dev.js`, `/env.prod.js`, `/__ENV.js`, `/env-config.js` | JS app (generic) | The environment object for one named environment | **Medium** | The full path set is in the nuclei template, which matches on `module.exports` / `window.__ENV =` / `NODE_ENV` / `TOKEN` / `KEY` / `PASSWORD` / `VERSION` and excludes Bootstrap/jQuery signatures ([nuclei `javascript-env`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/javascript-env.yaml)). Our probe list has only `/env.js` |
| `/manifest.json` (PWA) | Any SPA | The PWA manifest: `start_url`, `scope`, icons — recon | **Low** | Already on our list (`config_probe.go:17`) |
| `/manifest.webmanifest` | Any PWA | Same, under the other conventional name | **Low** | Not on our list |

---

## 3. Nuxt / SvelteKit / Angular / Remix / Gatsby / Blazor

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/<route>/_payload.json` | Nuxt 3/4 | The extracted SSR payload for a cached route — the same data `useFetch`/`useAsyncData` loaded, including `/api/me`-style profile, tenant and token values | **Critical** | CVE-2026-71316 / GHSA-wm8w-6qjm-cv43: the payload cache was keyed only on path, so the first authenticated user's payload was served to a later unauthenticated request. CVSS 7.5, CWE-524 + CWE-862, fixed in 4.5.1 ([advisory](https://github.com/nuxt/nuxt/security/advisories/GHSA-wm8w-6qjm-cv43)) |
| `/_nuxt/` | Nuxt 3 | The build output directory: hashed chunks, the entry, and the payload-extraction router | **Medium** | Nuxt 3 emits to `.output/public/_nuxt/` ([nuxt/nuxt#22464](https://github.com/nuxt/nuxt/issues/22464)) |
| `/nuxt.config.js`, `/nuxt.config.ts` | Nuxt | Build/runtime config, `runtimeConfig` keys, modules, and `public` values inlined at build time | **Medium** | Dedicated template, matching `export default {` + `buildModules: [` and a JS content type ([nuclei `nuxtjs-config-file`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/nuxtjs-config-file.yaml)). Our list has only the `.js` variant |
| `/_app/immutable/` | SvelteKit | The client-side app: every hashed chunk and node module of the built SvelteKit app, plus its route manifest | **Medium** | SvelteKit's build output puts assets under `output/client/_app/immutable/` ([sveltejs/kit#8791](https://github.com/sveltejs/kit/issues/8791)); the directory is the app's logic root ([DeepWiki: SvelteKit build output](https://deepwiki.com/d3fend/d3fend/3.1-sveltekit-build-output-and-static-deployment)) |
| `/.svelte-kit/` | SvelteKit (dev / build dir) | The generated route manifest, the app template, and the SSR manifest | **Medium** | The build directory SvelteKit writes before an adapter consumes it ([SvelteKit adapters](https://svelte.dev/docs/kit/adapters)) |
| `/angular.json`, `/.angular.json`, `/angular-cli.json`, `/.angular-cli.json` | Angular | The full build graph: every `project`/`architect` target, the `outputPath`, `assets` globs, `stylePreprocessorOptions`, and `allowedCommonJsDependencies` | **Medium** | Dedicated template matching `"root":` + `"config":` with a JSON content type ([nuclei `angular-json`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/angular-json.yaml)) |
| `/.angular/cache/` | Angular | The **esbuild/vite build cache**: cached transform output of every source file, keyed by path | **Medium** | The directory exists on developer machines and is routinely committed by mistake because it is not always in `.gitignore` ([Stack Overflow](https://stackoverflow.com/questions/74996394/yet-another-gitignore-not-ignoring-angular-cache-entry)) |
| `/page-data/<route>/page-data.json` | Gatsby | The page's GraphQL query result as JSON, and `/page-data/app-data.json` the build hash | **Medium** | Gatsby documents `public/page-data/` as the page-data directory ([Gatsby caching docs](https://www.gatsbyjs.com/docs/how-to/previews-deploys-hosting/caching/)) |
| `/page-data/sq/d/<hash>.json` | Gatsby (static query) | The result of a `useStaticQuery` — arbitrary app data fetched at build time, keyed by an opaque hash | **Medium** | Newer Gatsby stores static-query results under `public/page-data/sq/d/` ([Stack Overflow](https://stackoverflow.com/questions/58942573/access-json-chunk-exported-from-gatsby-static-query)) |
| `/build/client/.vite/manifest.json` | Remix (Vite) | The source-file→chunk map of the client build | **Medium** | Same shape as §2's `/.vite/manifest.json`; the Remix issue shows it served from `remix.run/.vite/manifest.json` ([remix-run/remix#8589](https://github.com/remix-run/remix/issues/8589)) |
| `/_framework/blazor.boot.json` | Blazor WebAssembly | The WASM boot manifest: assembly names and resource hashes — the app's full module inventory | **Low** | On the standard discovery wordlist ([SecLists `common.txt`](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |

---

## 4. Backend config and secret files

### 4.1 Version-control internals (the single most productive class)

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/.git/config` | Git | The remote URL — **often `https://user:token@host/repo.git`** — plus every submodule URL and branch description | **Critical** | Dedicated template extracts `url ?= https?://(.*:.*)@`, `AUTHORIZATION: basic (.*)` and `pass = (.*)` ([nuclei `git-config`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/git-config.yaml), CVSS 5.3/CWE-200). **Measured:** Intruder pointed a memory-walking tool at 3.5M live hosts and found 28,000 exposed repositories yielding 400 AWS access keys, 107 Stripe secret keys, 123 OpenAI API keys, 80 Telegram tokens and 17 GitHub PATs, many still valid ([Intruder research](https://www.intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up)) |
| `/.git/HEAD` | Git | The current branch ref — the entry point into the whole object graph | **Medium** | One of the two paths gitreaper tries first, alongside `packed-refs` and common branch names `main`/`master`/`develop` ([Intruder research](https://www.intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up)). Our crawl follows `/.git/HEAD` nowhere |
| `/.git/packed-refs` | Git | Every branch and tag ref in one file | **Medium** | Same reference. A ref is a path into the commit graph |
| `/.git/logs/HEAD` | Git | The **reflog** — commits that were on branches since deleted or rewritten, so secrets in "removed" history are still reachable | **Medium** | gitreaper explicitly notes reflogs "retain commit hashes for commits that no branch currently points to" and that this "is a common mistake, and frequently where the most impactful leaks are found" ([Intruder research](https://www.intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up)) |
| `/.gitignore` | Git | The **negative space** of the repo: the names of files and directories that exist but are not served — `secrets/`, `prod.env`, `backup/`, `*.pem` | **Medium** | Dedicated template ([nuclei `exposed-gitignore`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/exposed-gitignore.yaml)); it also matches `assets/.gitignore` and `includes/.gitignore` |
| `/.git/index`, `/.git/modules/` | Git | The index (tracked file list with stat metadata) and submodule working trees | **Low–Medium** | Both on the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/.svn/entries` | Subversion | The SVN working-copy index: every versioned path with its revision and author | **Medium** | Dedicated template, matching the `dir`/`svn://`/`[0-9a-f]{32}` signatures with a `text/plain` content type ([nuclei `exposed-svn`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/exposed-svn.yaml)) |
| `/.hg/hgrc` | Mercurial | The repo's `.hg/hgrc`: paths, `web` push settings, and sometimes `[web] allow-push` with credentials | **Medium** | Dedicated template matching `[paths]` + `default` ([nuclei `exposed-hg`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/exposed-hg.yaml)). `/requires` (the sibling the brief names) is the per-file requirements list |
| `/.bzr/`, `/.darcs/` | Bazaar / Darcs | The VCS working state | **Low** | Both have dedicated templates ([nuclei `exposed-bzr`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/exposed-bzr.yaml), `exposed-darcs`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/exposed-darcs.yaml)) |

### 4.2 Environment and framework config

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/.env.bak`, `/.env.backup`, `/.env.old`, `/.env.save`, `/.env.example`, `/.env.staging`, `/.env.prod`, `/.env.production.local`, `/.envrc` | Node/Python/Ruby | The same secrets as `/.env`, in a file the deploy forgot to exclude | **Critical** | SurfaceCheckr names the exact set crawlers walk: "crawlers that do nothing all day but request `/.env`, `/.env.local`, `/.env.production`, and `/.env.bak`" ([source](https://surfacecheckr.com/learn/exposed-files/env-file-exposed-publicly)). Our list has `/.env`, `/.env.local`, `/.env.development`, `/.env.production`, `/.env.example` — **not** the `.bak`/`.backup`/`.old`/`.save` variants |
| `/.env` | Any | `DATABASE_URL` with its password, payment keys, `JWT_SECRET`, `AWS_SECRET_ACCESS_KEY` | **Critical** | Already on our list (`config_probe.go:18`). The exploit chain is standard: connect to the DB directly, forge sessions with `JWT_SECRET`, refund with the Stripe secret ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/env-file-exposed-publicly)) |
| `/.npmrc` | Node | `//registry.npmjs.org/:_authToken=<token>` — a **publish-scoped** npm token | **High** | Dedicated template matching `_authToken=` or `_auth=` ([nuclei `npmrc-authtoken`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/npmrc-authtoken.yaml)); npm's own docs define the file ([npm docs](https://docs.npmjs.com/cli/v8/configuring-npm/npmrc)) |
| `/.yarnrc.yml` | Yarn Berry | `npmAuthToken:` — the Yarn equivalent of the npm token | **High** | Same class as `/.npmrc`. Not covered by any nuclei template we found |
| `/.netrc` | Unix tooling | Saved login credentials for hosts the tooling talks to | **High** | Dedicated template ([nuclei `netrc`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/netrc.yaml)); named in the infra-file table at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)) |
| `/.pypirc` | Python packaging | The PyPI upload token (`[pypi] password = <token>`) | **High** | Dedicated template ([nuclei `pypirc-credentials-exposure`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/pypirc-credentials-exposure.yaml)) |
| `/.htpasswd` | Apache | The htpasswd hash list for protected directories | **Medium** | Dedicated template ([nuclei `htpasswd-detection`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/htpasswd-detection.yaml)); on the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/.vscode/sftp.json` | VS Code | The deploy host, username, and password or key path for the SFTP target | **High** | Named in the infra-file table at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)); dedicated template ([nuclei `vscode-sftp`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/vscode-sftp.yaml)) |
| `/credentials.json` | OAuth client | `client_id` + `client_secret` for an OAuth app | **High** | Dedicated template requiring both `"client_secret":` and `"client_id":` ([nuclei `credentials-json`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/credentials-json.yaml)) — it also probes `/assets/credentials.json` |
| `/service-account.json`, `/google-services.json` | GCP | The service-account private key, `client_email`, `project_id` | **Critical** | Our list has both (`config_probe.go:35-36`). Dedicated templates exist: `service-account-credentials`, `google-services-json` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/service-account-credentials.yaml)) |
| `/.config/gcloud/credentials.db`, `/.config/gcloud/application_default_credentials.json` | GCP ADC | The local ADC file — OAuth refresh token plus the client secret of the desktop app | **Critical** | GCP documents the ADC search order and the exact path: Linux/macOS `$HOME/.config/gcloud/application_default_credentials.json`, Windows `%APPDATA%\gcloud\application_default_credentials.json` ([Google Cloud docs](https://cloud.google.com/docs/authentication/application-default-credentials)). The gcloud console DB is at `~/.config/gcloud/credentials.db` — dedicated template matches `SQLite` + `client_id` ([nuclei `gcloud-credentials`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/gcloud-credentials.yaml)) |
| `/.aws/credentials`, `/.aws/config` | AWS | `aws_access_key_id` + `aws_secret_access_key` — the literal keys to the account | **Critical** | Dedicated template extracts the AKIA-family id and the 40-char secret, CVSS 9.4 ([nuclei `aws-credentials`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/aws-credentials.yaml)). Demonstrated end-to-end: `aws s3 ls --profile loot` listing `your-app-prod-backups every-customer-export.csv` ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)) |
| `/.s3cfg` | s3cmd | `access_key` / `secret_key` for the S3 account | **High** | The classic s3cmd config file. Not covered by a nuclei template we found |
| `/.kube/config` | Kubernetes | The kubeconfig: cluster API server, CA, and a user token | **Critical** | Standard kubeconfig location. Not covered by a nuclei template we found |
| `/terraform.tfstate` | Terraform | The **entire infrastructure as Terraform recorded it** — every resource, and provider-stored secrets as plaintext attributes (DB passwords, generated keys) | **Critical** | Dedicated template ([nuclei `terraform-tfstate-exposure`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/terraform-tfstate-exposure.yaml)); the plaintext-attribute behaviour is documented at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)) |
| `/.terraform/` | Terraform | The module cache and the `.terraform.lock.hcl` provider hashes | **Low** | Named in the deploy-exclude list at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)) |

### 4.3 Dependency manifests and build files (recon, not credentials)

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/package.json` | Node | Every dependency and its version range, the `scripts` block (which names deploy commands and their flags), `homepage`, `browser` field | **Low** | Dedicated template matching `name` + `version` with a JSON content type ([nuclei `package-json`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/package-json.yaml)) |
| `/package-lock.json` | Node | The **resolved** dependency graph — every transitive package at an exact version, and the `resolved` URLs, which for private registries carry the auth token | **Low–Medium** | Same template probes it ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/package-json.yaml)); the `npm-shrinkwrap` variant has its own template ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/npm-shrinkwrap.yaml)) |
| `/yarn.lock`, `/pnpm-lock.yaml`, `/npm-shrinkwrap.json` | Node | The pinned dependency graph | **Low** | Dedicated templates: `yarn-lock` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/yarn-lock.yaml)), `pnpm-lock`, `npm-shrinkwrap-exposure` |
| `/composer.json`, `/composer.lock`, `/vendor/composer/installed.json` | PHP | The PHP dependency graph and, in `installed.json`, the install paths | **Low** | Dedicated template with four paths ([nuclei `composer-config`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/composer-config.yaml)) |
| `/requirements.txt`, `/Gemfile`, `/Gemfile.lock`, `/Pipfile`, `/Pipfile.lock`, `/pyproject.toml`, `/poetry.lock` | Python / Ruby | The Python and Ruby dependency graphs with exact versions | **Low** | Dedicated templates: `python-requirements-disclosure` (probes `/requirements.txt`, `/requirements/requirements.txt`, `/app/requirements.txt`, `/src/requirements.txt` — [nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/python-requirements-disclosure.yaml)), `github-gemfile-files` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/github-gemfile-files.yaml)) |
| `/Dockerfile` | Docker | The base image and version, the build steps, `ENV` values, and `ARG`/`RUN` lines that bake secrets into layers | **Medium–High** | Named in the recon table at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/phpinfo-server-status-exposed)); dedicated template `dockerfile-hidden-disclosure` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/dockerfile-hidden-disclosure.yaml)) |
| `/docker-compose.yml`, `/docker-compose.yaml`, `/docker-compose.override.yml`, `/docker-compose.prod.yml`, `/docker-compose.production.yml`, `/docker-compose.staging.yml`, `/docker-compose.dev.yml` | Docker Compose | The **service topology and every environment value baked into it** — "almost always includes database passwords, API keys, SMTP credentials" | **Critical** | Dedicated template probes seven variants and matches `version: ` + `services:` ([nuclei `docker-compose-config`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/docker-compose-config.yaml), CVSS 5.3). The plaintext-secrets behaviour is documented at ([WhiteWebSecurity](https://www.whitewebsecurity.com/guides/docker-compose-exposed.html)) and ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)) |
| `/Procfile` | Heroku | The process types and their commands — the app's runtime topology | **Low** | Dedicated template ([nuclei `procfile-config`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/procfile-config.yaml)) |
| `/Makefile` | Build | Build targets, and often the deploy target's `curl`/`aws`/`ssh` invocations | **Low** | Dedicated template ([nuclei `makefile-exposure`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/makefile-exposure.yaml)); on the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/vercel.json` | Vercel | `builds`, `routes` and `use` — the deployment topology and any serverless entry points | **Low–Medium** | Dedicated template matching `"builds": [`, `"routes": [` and `"use": "@vercel` ([nuclei `vercel-config-file`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/vercel-config-file.yaml)) |

### 4.4 Backups, archives and logs

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql`, `/backup.zip`, `/backup.tar.gz`, `/site.zip`, `/www.zip` | Any | **The whole database** — users, emails, password hashes, orders, payments, API tokens stored in plaintext columns | **Critical** | The filenames are "depressingly predictable" and crawlers carry a wordlist of exactly these names ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/database-backup-exposed-web)). The wordlist to use is [SecLists `Common-DB-Backups.txt`](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/Common-DB-Backups.txt) — 400+ names including `db_backup.*`, `dump.*`, `mysql.*`, `users.sql`, `customers.sql`, `accounts.sql` |
| `/error_log`, `/debug.log`, `/access_log`, `/error.log` | Any | The **request replay**: every URL requested, every query string, every cookie and `Authorization` header that was logged | **High** | "The error log and access log in your web root are a replay of every request, tokens included" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/server-log-files-exposed-web)); the same page's `error_log`/`access_log` entries are on the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/id_rsa`, `/id_rsa.pub`, `/.ssh/id_rsa`, `/.ssh/authorized_keys`, `/.ssh/known_hosts` | OpenSSH | A **private key**; `authorized_keys` names the accounts that can log in | **Critical** | `id_rsa`, `id_rsa.pub`, `authorized_keys` and `known_hosts` are all on the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)). Dedicated templates exist for `putty-private-key-disclosure` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/putty-private-key-disclosure.yaml)) |
| `/keystore.jks`, `/site-backup.zip` | Java | The signing keystore — with it, tokens signed by the app are forgeable | **High** | Covered at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/java-keystore-backup-archive-exposed)) |

### 4.5 Server config and status pages

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/nginx.conf`, `/Caddyfile`, `/httpd.conf`, `/apache2.conf` | Web server | The server's own configuration: `root`, `server_name`, include paths, proxy targets, and sometimes `auth_basic_user_file` paths | **Medium** | Dedicated template `nginx-config` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/nginx-config.yaml)); the recon table at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/server-config-recon-files-exposed)) names `nginx.conf`, `.user.ini` and `authorized_keys` |
| `/phpinfo.php`, `/info.php`, `/phpinfo`, `/i.php`, `/test.php` | PHP | The exact PHP version, every loaded module, absolute filesystem paths, and the server environment — which sometimes holds values never meant to be public | **Medium** | "An exact version number isn't a vulnerability by itself. It's the line an attacker searches a CVE database for" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/phpinfo-server-status-exposed)). Dedicated template `phpinfo-files` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/phpinfo-files.yaml)) |
| `/server-status`, `/server-info` | Apache (mod_status / mod_info) | Live request state: client IPs, the URLs being hit right now, uptime; and the full module list | **Medium** | Dedicated template family `plesk-stat` / `perl-status` / `apache-*`; the recon table at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/phpinfo-server-status-exposed)) describes `/server-status` as "Apache's live status page" |
| `/web.config` | IIS | Rewrite rules, and occasionally connection strings | **Medium** | Already on our list (`config_probe.go:30`). Named in the recon table at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/phpinfo-server-status-exposed)) |
| `/wp-config.php`, `/wp-config.php.bak`, `/wp-config.php.save`, `/wp-config.php.old`, `/wp-config.php.txt`, `/wp-config.php~` | WordPress | DB name/user/password, DB host, the auth keys and salts, and `AUTH_KEY` — enough to forge login cookies | **Critical** | "Text editors and backup scripts often leave artifacts like wp-config.php.save or wp-config.php.bak in the webroot, which web servers serve as plain text, instantly compromising database credentials" ([WordPress Exposure Checker](https://cyberfurl.com/tools/wordpress-exposure-checker)). `/wp-config.php.bak` is on the standard sensitive-path list ([chs.us](https://chs.us/guides/bug-bounty/)) |
| `/.DS_Store`, `/Thumbs.db` | macOS / Windows | The **folder index** — filenames in that directory, including ones never linked | **Medium** | Dedicated template matching the `DSDB`/`Bud1` magic and excluding HTML bodies ([nuclei `ds-store-file`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/ds-store-file.yaml)); `ds_store_exp` extracts the filenames and maps the whole server ([lijiejie/ds_store_exp](https://github.com/lijiejie/ds_store_exp)) |
| `/trace.axd`, `/elmah.axd` | ASP.NET | The request trace and the error log — request URLs, headers, session ids | **Medium** | Standard ASP.NET diagnostic endpoints. *No primary-source citation found in this pass — treat as heuristic* |
| `/?debug=true`, `/_debug/`, `/debug/` | Framework debug | Debug output: stack traces, SQL, and framework configuration | **Low–Medium** | *Heuristic — no primary-source citation found in this pass* |
| `/?XDEBUG_SESSION_START` | PHP + Xdebug | Triggers Xdebug's error display, which prints file paths, the SQL query, and `$_SERVER` — including environment variables | **Medium** | *Heuristic — the Xdebug feature is well known but we found no primary-source citation in this pass* |

### 4.6 API documentation, GraphQL and admin surfaces

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/actuator/env` | Spring Boot | Every property key, the active profiles, and the config structure; values are masked to `******` by default, but **cleartext when `management.endpoint.env.show-values` is not `never`** | **High** | The endpoint list and the sanitisation rule are documented by the vendor: "Information returned by the /env, /configprops and /quartz endpoints can be sensitive, so by default values are always fully sanitized" ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)). Even masked, the structure leaks the DB host and every key ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/spring-actuator-exposed)) |
| `/actuator/heapdump` | Spring Boot (JVM) | A **binary snapshot of the JVM's entire memory** — every string the app is holding: DB passwords, API keys, live session tokens, JWTs mid-flight. **Nothing is masked** | **Critical** | The endpoint returns an HPROF file on HotSpot ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)); "the heap dump is the single richest file a Spring app can leak" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/spring-actuator-exposed)). Default web exposure is only `health`, so a 200 means `management.endpoints.web.exposure.include=*` or an old Boot version |
| `/actuator/configprops` | Spring Boot | Every `@ConfigurationProperties` value — the same class of data as `/env` | **High** | Same vendor doc and same masking rule ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)) |
| `/actuator/mappings` | Spring Boot | **Every `@RequestMapping` path in the app** — the complete route map including internal and admin endpoints | **High** | "Displays a collated list of all `@RequestMapping` paths" ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)). Route map for a Java app |
| `/actuator/threaddump`, `/actuator/loggers`, `/actuator/beans`, `/actuator/sessions`, `/actuator/httpexchanges`, `/actuator/conditions`, `/actuator/metrics`, `/actuator/sbom`, `/actuator/auditevents` | Spring Boot | Internal class structure, mutable logger levels, the bean graph, live session identifiers, the last 100 request/response exchanges, the SBOM | **Medium–High** | All in the vendor's endpoint table ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)). `sbom` is a new addition and names every dependency at its exact version |
| `/actuator` | Spring Boot | The **discovery page** — links to every exposed endpoint, so one request tells you which of the above are reachable | **Medium** | "A discovery page is added with links to all the endpoints. The discovery page is available on `/actuator` by default" ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)). Probe this **first** — it is one request that enumerates the rest |
| `/actuator/health` | Spring Boot | Liveness/readiness, and with `management.endpoint.health.show-details=always` the **per-component detail**: database hostnames, Redis, mail, disk | **Medium** | `show-details` defaults to `never` ([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)) |
| `/swagger.json`, `/swagger-ui.html`, `/swagger-ui/`, `/v2/api-docs`, `/v3/api-docs`, `/api-docs`, `/openapi.json`, `/v1/api-docs` | OpenAPI / Swagger | The **entire API contract**: every path, method, parameter, request body schema and response schema | **Medium–High** | Our own evidence layer already lists eight of these paths (`internal/evidence/openapi.go:26-35`) — but that collection is operator-triggered, not part of the crawl, and it only reads a spec it finds via Swagger UI or an initializer script. Probing the canonical paths directly is cheaper |
| `/graphql` | GraphQL | The schema and, with introspection on, the whole type graph | **High** | Our crawl already detects and introspects GraphQL endpoints (`internal/crawl/graphql.go:83-90` lists `/graphql`, `/api/graphql`, `/gql`, `/v1/graphql`, `/v2/graphql`, `/graph`) |
| `/graphiql`, `/graphiql/`, `/playground`, `/playground/`, `/voyager`, `/graphql-playground` | GraphQL IDE | An **interactive query console** — schema browsing plus the ability to author mutations, with no client-side tooling needed | **High** | "The GraphiQL Explorer or GraphQL Playground interface is publicly accessible in your production environment" — a named vulnerability class ([Acunetix](https://www.acunetix.com/vulnerabilities/web/graphiql-explorer-playground-enabled/)). Not on our GraphQL path list |
| `/.well-known/openid-configuration` | OIDC provider | The OP's issuer, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `registration_endpoint` (the **dynamic client registration** endpoint — register your own client), `jwks_uri`, and the supported signing algorithms | **Medium–High** | The path is mandated: "OpenID Providers supporting Discovery MUST make a JSON document available at the path formed by concatenating the string `/.well-known/openid-configuration` to the Issuer" ([OpenID Connect Discovery 1.0, §4](https://openid.net/specs/openid-connect-discovery-1_0.html)). The metadata fields are enumerated in §3 of the same spec |
| `/.well-known/security.txt`, `/security.txt` | Any | The disclosure policy: contact addresses, the policy URL, an **encryption key URL**, `Expires`, `Preferred-Languages` | **Low** | Mandated location: "organizations MUST place the `security.txt` file under the `/.well-known/` path" ([RFC 9116 §3](https://www.rfc-editor.org/rfc/rfc9116.html)). Already covered by our VDP layer (`internal/vdp`) |
| `/.well-known/jwks.json` | OIDC / JWT | The **public** signing keys — reconnaissance for a `alg`/key-confusion attack, not a credential leak | **Low** | On the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/.well-known/assetlinks.json`, `/.well-known/apple-app-site-association` | Android / iOS | The app-to-domain association allowlist — which mobile apps are trusted on this domain | **Low** | Both on the discovery wordlist ([SecLists](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)) |
| `/crossdomain.xml`, `/clientaccesspolicy.xml` | Flash / Silverlight | The cross-origin allowlist — which origins may read this site's data | **Medium** | Dedicated template for `crossdomain.xml` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/crossdomain-xml.yaml)); both on the standard sensitive-path list ([chs.us](https://chs.us/guides/bug-bounty/)) |

### 4.7 Deploy artifacts (build output shipped by mistake)

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/.serverless/cloudformation-template-update-stack.json` | Serverless Framework (AWS) | The Lambda environment with **every secret reference resolved to its real value** — `DATABASE_URL` with the password, `STRIPE_SECRET_KEY` in plaintext | **Critical** | "The indirection that kept the secret out of your source code is gone in the build output. The real values are right there" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/deploy-artifacts-iac-output-exposed)) |
| `/.serverless/serverless-state.json` | Serverless Framework | The same resolved environment, in the deploy state | **Critical** | Same reference |
| `/cdk.out/manifest.json` | AWS CDK | The **entire infrastructure map**: every CloudFormation stack, the artifacts each produces, the dependencies between them, the asset hashes, the environment each targets | **High** | "For an attacker, it's a free map of how your infrastructure is wired — it hands over the floor plan" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/deploy-artifacts-iac-output-exposed)) |
| `/git.properties` | Spring Boot (`git-commit-id` plugin) | `git.commit.id`, `git.branch`, and — when configured — `git.remote.origin.url=https://user:token@host/repo.git`, a **working set of repo credentials** | **Medium–High** | The plugin writes `git.properties` into the build ([Spring Boot build docs](https://docs.spring.io/spring-boot/reference/how-to/build/generating-info.html)); the credential-bearing configuration is documented at ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/deploy-artifacts-iac-output-exposed)) |
| `/_redirects` | Netlify / Cloudflare Pages | The rewrite rules — and the common anti-pattern of a proxy rule that **embeds an API key as a query parameter** | **High** | "The proxy rule was meant to hide the key from the browser. It published the key to anyone who reads the file" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/nextjs-build-output-secrets-exposed)) |
| `/_worker.js.map` | Cloudflare Pages (SvelteKit/Astro/Remix adapter) | The **server** code de-minified — request handlers, auth checks, and every hardcoded value | **Critical** | "With the map, a stranger reads your backend the way you wrote it" ([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/nextjs-build-output-secrets-exposed)). Same source-map mechanism as §3, but the source is server-side |
| `/_headers` | Netlify / Cloudflare Pages | Custom response headers — sometimes `Set-Cookie` or auth headers | **Low** | Dedicated template `netlify-headers-config-exposure` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/netlify-headers-config-exposure.yaml)) |

---

## 5. CI/CD and supply chain

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/.github/workflows/<name>.yml` | GitHub Actions | The pipeline definition: `secrets` referenced, `run:` blocks, `pull_request_target` triggers, third-party actions pinned by tag | **Medium–High** | Dedicated template lists 27 workflow filenames — `ci.yml`, `main.yml`, `build.yml`, `test.yml`, `release.yml`, `publish.yml`, `deploy.yml`, `docker.yml`, `snyk.yml`, … — and matches on the `on:` / `jobs:` / `steps:` / `uses:` keys ([nuclei `github-workflows-disclosure`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/github-workflows-disclosure.yaml)). The trigger set that matters for escalation is `pull_request_target` and `workflow_dispatch` ([GitHub Actions policies](https://docs.github.com/en/actions/concepts/about-actions-policies)) |
| `/.gitlab-ci.yml`, `/gitlab-ci.yml`, `/.gitlab-ci/variables.yml` | GitLab CI | Pipeline stages, `variables:` (which is where the deploy secrets live), and the `image:`/`script:` blocks | **Medium–High** | Dedicated template with exactly these three paths ([nuclei `gitlab-ci-yml`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/gitlab-ci-yml.yaml)); the template's own description names "API keys, tokens, environment variables, and other credentials" |
| `/.circleci/config.yml` | CircleCI | Orbs, jobs, and `run:` blocks that call the deploy CLI | **Medium** | Dedicated template matching `version: ` + `jobs:` ([nuclei `circleci-config`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/circleci-config.yaml)) |
| `/Jenkinsfile` | Jenkins | The pipeline DSL, credential IDs, and the agent labels | **Medium** | Standard Jenkins convention — the file sits at the repository root by default and is committed. *We found no dedicated nuclei template for it in this pass; the closest is `pipeline-configuration` ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/pipeline-configuration.yaml))* |
| `/.azure-pipelines.yml`, `/azure-pipelines.yml` | Azure Pipelines | Trigger, `pool:`, `variables:` — the template matches on all three | **Medium** | Dedicated template with both paths ([nuclei `azure-pipelines-exposed`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/azure-pipelines-exposed.yaml)) |
| `/.travis.yml` | Travis CI | `language:`, `before_script:`, `jobs:` — and historically, encrypted-but-decryptable credentials | **High** | Dedicated template, severity `high`, matching `before_script:` + `jobs:` + `language:` ([nuclei `travis-ci-disclosure`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/travis-ci-disclosure.yaml)). The template cites the 2021 Travis CI flaw that exposed secrets across thousands of open-source projects ([Ars Technica](https://arstechnica.com/information-technology/2021/09/travis-ci-flaw-exposed-secrets-for-thousands-of-open-source-projects/)) |
| `/bitbucket-pipelines.yml` | Bitbucket Pipelines | `pipelines:` and `step:` blocks, with the deploy credentials referenced by name | **Medium** | Dedicated template ([nuclei `bitbucket-pipelines`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/bitbucket-pipelines.yaml)) |
| `/.drone.yml` | Drone CI | `kind:`, `name:`, `steps:` and the image each step runs | **Medium** | Dedicated template, severity `high` ([nuclei `detect-drone-config`](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/configs/detect-drone-config.yaml)) |
| `/sonar-project.properties` | SonarQube | The project key, organisation, and the server URL — and sometimes `sonar.login` | **Low** | *Standard Sonar convention; no dedicated template found in this pass* |
| `/sonar-project.properties`, `/sonar/` | SonarQube (running) | The analysis metadata and, on `/api/issues/search`, the issue list with internal file paths and code snippets | **Medium** | *Heuristic for the running-instance paths* |

---

## 6. Cloud storage and container registries at the web root

These are the cases where the **deploy root is the bucket**. A web server pointed at an S3
prefix or a GCS bucket serves whatever is in it, including the credential files the CI
dropped there.

| path | stack | what it leaks | severity hint | notes |
| --- | --- | --- | --- | --- |
| `/` with a bucket listing | S3 / GCS / Azure Blob | The **entire bucket index** — every object name, when the bucket has list permission | **High** | A GCS bucket configured for website hosting serves objects at `http://storage.googleapis.com/<bucket>/<object>` ([GCS static website hosting](https://codesignal.com/learn/courses/gcp-core-compute-and-storage-services/lessons/gcs-static-website-hosting)); a bucket with `allUsers` list permission enumerates itself ([nuclei `cloud/aws/s3/s3-public-read`](https://github.com/projectdiscovery/nuclei-templates/blob/main/cloud/aws/s3/s3-public-read.yaml)) |
| `/.aws/`, `/.gcs/`, `/.azure/`, `/blob/`, `/.minio/` | Deploy directory served as web root | Whatever the CI left in the bucket — `.aws/credentials` above all | **Critical** (if `.aws/`) | The realistic shape of this finding is `/.aws/credentials` (§4.2) and the client-side cloud SDK configs that sit beside it. The bare directory prefixes are not standard SDK locations; treat them as *bucket-prefix* guesses, not as credential paths. GCS's real credential paths are `~/.config/gcloud/...` ([Google Cloud docs](https://cloud.google.com/docs/authentication/application-default-credentials)); MinIO's is `~/.minio/config.json` |

---

## 7. Source maps: what actually leaks, and what a scanner should do with it

### 7.1 What is in the file

A source map is JSON following the Source Map v3 spec. The fields, per the reference
implementation's own documentation
([mozilla/source-map on npm](https://www.npmjs.com/package/source-map)):

| field | type | what it is |
| --- | --- | --- |
| `version` | int | format version (3) |
| `file` | string | the generated file the map describes |
| `sources` | string[] | **the original source file paths** — `src/lib/auth.ts`, `webpack://app/./src/api/client.js` |
| `names` | string[] | the **original identifiers** behind mangled symbols (`a` → `apiKey`) |
| `sourcesContent` | string[] (optional) | **the full, original text of every source file** |
| `mappings` | string | base64-VLQ line/column mappings |
| `sourceRoot` | string (optional) | URL root the `sources` are relative to |
| `x_google_ignoreList` | int[] (optional) | indices of third-party sources the developer wants devtools to ignore |

### 7.2 Can the original source — with secrets — be recovered from a map?

**Yes, and it is not a reconstruction: it is the literal file.** `sourcesContent` holds
"the full, original text of every source file that went into the bundle" — the variable
names, the comments, the folder structure, the TODO you left in. "Not a reconstruction.
The actual files"
([SurfaceCheckr](https://surfacecheckr.com/learn/leaked-secrets/source-maps-production-security)).
The reference implementation exposes it directly through
`SourceMapConsumer.prototype.sourceContentFor(source, returnNullOnMissing)`, and
`hasContentsOfAllSources()` tells you up front whether every source's content is embedded
([source-map API docs](https://www.npmjs.com/package/source-map)).

The recovery is one `JSON.parse` and one array index. There is no decompilation step.

**But `sourcesContent` is optional**, and when it is absent you get structure and names
without code: "Source maps can only reconstruct original source content when the `.map`
file includes `sourcesContent`. If `sourcesContent` is missing, the wrapper still saves
the `.js`, `.map`, and `urls.txt`, and writes a reconstructed file listing the sources
referenced by the map"
([source-map-reconstruct](https://github.com/Bugatsec/source-map-reconstruct)).

### 7.3 What the tools do

| tool | what it gives you | citation |
| --- | --- | --- |
| **`source-map-explorer`** (npm, 3.9k stars) | Maps every generated byte back to its source file and renders a treemap; `--json` / `--tsv` / `--html` output. Handles inline `data:` maps. Its `--tsv` output is the **file inventory** of the original app — the fastest way to learn the source tree of a bundle you have only seen minified | [source-map-explorer](https://github.com/danvk/source-map-explorer) |
| **mozilla/source-map** (npm, 144M weekly downloads) | The reference library: `SourceMapConsumer.with`, `originalPositionFor`, `generatedPositionFor`, `eachMapping`, `sourceContentFor`, `hasContentsOfAllSources`, `walkSourceContents` | [source-map](https://www.npmjs.com/package/source-map) |
| **`source-map-reconstruct`** (npm) | A wrapper around the above built for security research: downloads the JS and the map, reconstructs a combined readable file **from `sourcesContent`**, writes each original source to its own file under `raw/` preserving the `webpack://` tree, writes `raw/MANIFEST.txt` mapping `sources[]` → file, and appends to `urls.txt`. Auto-discovers the map from the `//# sourceMappingURL=` comment or the `SourceMap` header, including inline `data:` maps. Sanitises path-traversal entries in source paths — sourcemap content is untrusted input | [source-map-reconstruct](https://github.com/Bugatsec/source-map-reconstruct) |
| **`unwebpack-sourcemap`** (Python) | Downloads a `.map` and unpacks the original sources to disk — the tool used in the Sentry engagement below | [unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap) |
| **`Sourcemapper`** (Node) | The tool used to recover hardcoded Stripe API secret keys from a production `.map` | [denandz/sourcemapper](https://github.com/denandz/sourcemapper), cited in [Sentry](https://blog.sentry.security/abusing-exposed-sourcemaps/) |
| **`recover-source`** | CLI that revives minified/uglified JS from its map into a source tree | [puntorigen/recover-source](https://github.com/puntorigen/recover-source) |

### 7.4 What a scanner should do with `sourcesContent`

Four distinct actions, in priority order:

1. **Scan every `sourcesContent` entry as its own body.** We already do this —
   `internal/crawl/crawl.go:1142-1149` calls `scanJS` on each embedded source. The gain
   over scanning the minified bundle is not the secret — it is the **attribution**: the
   finding lands on `src/lib/auth.ts` instead of `main.a1b2c3.js`, and the surrounding
   context (a comment saying `// internal only`, a `config/secrets.ts` filename) is
   readable.
2. **Treat `sources[]` as a finding in its own right**, even when `sourcesContent` is
   absent. The paths themselves leak the internal directory structure, the module names,
   the framework, and the API surface. `src/api/admin/users.ts` is a finding with no
   secret in it at all.
3. **Try to fetch `sources[]` as URLs.** The `sources` array frequently contains
   server-relative paths (`/static/js/src/App.tsx`) as well as `webpack://` virtuals.
   Those that resolve to a same-host URL are directly fetchable, and we already enqueue
   them — but only for entries that do **not** start with `webpack://`
   (`internal/crawl/crawl.go:1134-1140`), which is the right call and worth keeping.
4. **Record `names[]`.** `names` is the original identifier behind every mangled symbol;
   a name like `apiKey` or `stripeSecret` in a bundle whose variables are all `a`, `b`,
   `c` is a high-signal, low-noise detection input.

**What we do not yet do**, and should: record `sources[]` paths as a *structure* finding
and persist `names[]` for the AST pass.

### 7.5 How maps get shipped

| stack | switch | citation |
| --- | --- | --- |
| Create React App | `GENERATE_SOURCEMAP=false` | [SurfaceCheckr](https://surfacecheckr.com/learn/leaked-secrets/source-maps-production-security) |
| Next.js | `productionBrowserSourceMaps: true` emits browser source maps in the production build | [Next.js config docs](https://nextjs.org/docs/app/api-reference/config/next-config-js), [SurfaceCheckr](https://surfacecheckr.com/learn/leaked-secrets/source-maps-production-security) |
| Vite | `build.sourcemap: true` (`'inline'` embeds a data URI, `'hidden'` suppresses the comment) | [Vite build options](https://vite.dev/config/build-options) |
| Webpack | `devtool: 'source-map'` (public) vs `'hidden-source-map'` (map exists, no comment — so you must **guess the filename**) | [Sentry](https://blog.sentry.security/abusing-exposed-sourcemaps/) |

The `hidden-source-map` case is why a good scanner must try `<bundle>.js.map` even when no
`sourceMappingURL` comment is present. Our own extractor already does this fallback
(`internal/crawl/extract_params.go:40-45`).

---

## 8. The most productive paths, measured

Ordered by measured yield, not by opinion. Every number below is from the source cited.

**1. `/.git/config` (and `/.git/HEAD`, `/.git/logs/HEAD`, `/.git/packed-refs`).**
The single highest-yield path class in this file. Intruder walked 3.5M live hosts and
found **28,000 exposed repositories** yielding **400 AWS access keys, 107 Stripe API
keys, 123 OpenAI API keys, 80 Telegram tokens and 17 GitHub PATs**, many still valid;
credentials were found in a Python settings file (accessing a bucket of employment and
disciplinary documents) and in a previously committed `.env`
([Intruder](https://www.intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up)).

**2. `/.env` and its variants.** The canonical exposed-file finding. Crawlers "do nothing
all day but request `/.env`, `/.env.local`, `/.env.production`, and `/.env.bak`"
([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/env-file-exposed-publicly)).
At repository scale, GitGuardian found **23,770,171 new secrets** in public GitHub
commits during 2024 (+25% YoY), **4.61%** of the 69.6M public repositories scanned contain
a secret, and **70% of secrets leaked in 2022 are still valid** today
([GitGuardian State of Secrets Sprawl 2025](https://www.gitguardian.com/state-of-secrets-sprawl-report-2025)).

**3. Source maps.** The path to the *whole original source*, not just the bundle's
secrets. Two worked cases: a production `.map` yielded **hardcoded Stripe API secret
keys** that permitted unauthorised payments ([Sentry](https://blog.sentry.security/abusing-exposed-sourcemaps/));
and the same `.map` revealed an undocumented `updateUserData` function posting to
`/user/update-user-data` with `email`, `password` and `accessToken`, which the Sentry
engagement chained into a **full account takeover** via a user-enumeration endpoint
([Sentry](https://blog.sentry.security/abusing-exposed-sourcemaps/)).

**4. The JS bundle itself, spidered.** Intruder's JS-protocol spider over ~5M
applications found **42,000+ tokens across 334 secret types**: 688 code-repository tokens
(GitHub/GitLab, many with full repo access), 213 Slack webhooks, 98 Zapier webhooks,
plus CAD, link-shortener, email and PDF-converter API keys. Their finding is that a
non-spidering scanner "gets a base URL and not `https://portal.intruder.io/assets/index-DzChsIZu.js`,
where the secret resides"
([Intruder](https://www.intruder.io/research/secrets-detection-javascript),
[Hacker News](https://thehackernews.com/2026/01/why-secrets-in-javascript-bundles-are.html)).

**5. `/_next/static/<buildId>/_buildManifest.js` + `_ssgManifest.js`.** The route
inventory of a Next.js app, including routes nothing links to. The published case found a
hidden `/_admin/board` whose chunk carried `guard: null`, and an unauthenticated request
returned the real administrative submissions board
([mdk22](https://mdk22.github.io/patterns/build-manifest-route-disclosure/)).

**6. `/_next/data/<buildId>/<route>.json`.** SSG props served as raw JSON. Measured as
**CVSS 8.2**, unauthenticated mass PII leak plus user enumeration, with the internal
`userId` UUID harvested across the user base ([Faseel Research](https://www.faseel.app/research/nextjs-ssg-unauthenticated-pii-leak)).

**7. `/actuator/env` and `/actuator/heapdump`.** `/env` leaks the config structure (DB
host, every key, active profile) even with values masked to `******`; `/heapdump` returns
the JVM's memory with **nothing masked** — DB passwords, API keys, live session tokens,
JWTs mid-flight — and is how a signing secret is lifted to forge an admin session
([Spring Boot actuator docs](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html),
[SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/spring-actuator-exposed)).

**8. `/<route>/_payload.json` (Nuxt).** CVE-2026-71316, CVSS 7.5, CWE-524 + CWE-862: the
payload cache was keyed on path alone, so once an authenticated user warmed a protected
cached page, a later **unauthenticated** request received that user's SSR payload —
profile, tenant, token-like values included
([GHSA-wm8w-6qjm-cv43](https://github.com/nuxt/nuxt/security/advisories/GHSA-wm8w-6qjm-cv43)).

**9. Deploy artifacts: `/.serverless/cloudformation-template-update-stack.json`,
`/cdk.out/manifest.json`, `/_worker.js.map`, `/_redirects`.** The Serverless Framework
template resolves SSM and Secrets Manager references to their **literal values** inside
`Environment.Variables`; the CDK manifest maps every stack and artifact; the Cloudflare
worker map de-minifies the *server* code; and a `_redirects` proxy rule publishes the
"hidden" API key it was written to conceal
([SurfaceCheckr, deploy artifacts](https://surfacecheckr.com/learn/exposed-files/deploy-artifacts-iac-output-exposed),
[SurfaceCheckr, Next.js build output](https://surfacecheckr.com/learn/exposed-files/nextjs-build-output-secrets-exposed)).

**10. `/.next/prerender-manifest.json` + `/.next/required-server-files.json`.** The
preview-mode signing and encryption keys let a stranger forge the bypass cookie and read
draft content; `required-server-files.json` carries the inlined `env:` block
([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/nextjs-build-output-secrets-exposed)).

**11. `/backup.sql` and friends.** "There is nothing left to do. The data is already in
the file." One `GET` on a `mysqldump` output returns every table row — users, emails,
password hashes, orders, payments, plaintext API tokens — with no intrusion to detect,
because your log shows a file download
([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/database-backup-exposed-web)).

**12. `/docker-compose.yml` and `/.npmrc`.** `docker-compose.yml` "describes the full
configuration of your containerised application — including every environment variable
passed to each service. In practice, this almost always includes database passwords, API
keys, SMTP credentials" ([WhiteWebSecurity](https://www.whitewebsecurity.com/guides/docker-compose-exposed.html));
`/.npmrc` carries a publish-scoped npm token ([nuclei](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/exposures/files/npmrc-authtoken.yaml)).

**13. `/terraform.tfstate`.** "The blueprint and the keys in one JSON file" — the whole
infrastructure inventory with provider-stored secrets as plaintext attributes
([SurfaceCheckr](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed)).

---

## 9. Where our 40-path probe list stands against this

`internal/crawl/config_probe.go:8-48` currently probes, per host:
`/config.json`, `/config.js`, `/env.js`, `/env.json`, `/runtime-config.js`,
`/appsettings.json`, `/appsettings.Development.json`, `/settings.json`, `/manifest.json`,
`/.env`, `/.env.local`, `/.env.development`, `/.env.production`, `/.env.example`,
`/assets/config.json`, `/static/config.json`, `/config/config.json`,
`/config/appsettings.json`, `/api/config`, `/api/v1/config`,
`/.well-known/appconfig.json`, `/web.config`, `/parameters.json`, `/secrets.json`,
`/credentials.json`, `/firebase-config.json`, `/service-account.json`,
`/google-services.json`, `/debug.json`, `/version.json`, `/build.json`,
`/asset-manifest.json`, `/static/js/config.js`, `/js/config.js`, `/js/env.js`,
`/config/index.js`, `/server/config.json`, `/nuxt.config.js`, `/next.config.js`.

That is a good list of *config* files. It is missing **every** path in this document that
leaks a credential rather than a configuration, and it is missing the two Next.js
manifests that yield the **route inventory** — the single highest-value structural
finding available on a Next.js target.

The probe budget (`maxConfigProbesPerHost = 40`, `maxConfigProbesPerRun = 600`,
`config_probe.go:50-59`) is the constraint that matters. Thirty new paths does not fit
under 40. The ranking in §8 is the cut order: probe the §8 paths first, and make the
framework-specific ones **conditional** — `/.next/*` only when a Next.js fingerprint is
present, `/actuator/*` only on a Spring fingerprint, `.github/workflows/*.yml` only on a
GitHub-hosted deploy. That keeps the per-host cost of a non-matching target unchanged.

---

## Sources

- [Next.js `constants.ts` (manifest filenames, dist-dir layout)](https://github.com/vercel/next.js/blob/canary/packages/next/src/shared/lib/constants.ts)
- [Next.js `build/index.ts` (manifest writes, required-server-files, `PrerenderManifest`, `RoutesManifest`)](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/index.ts)
- [Next.js `build-manifest-plugin.ts` (`_buildManifest.js` emission path)](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/webpack/plugins/build-manifest-plugin.ts)
- [Next.js `middleware-plugin.ts` (middleware manifest shape)](https://github.com/vercel/next.js/blob/canary/packages/next/src/build/webpack/plugins/middleware-plugin.ts)
- [Next.js `next-dev-server.ts` (dev build id `development`, `__nextjs_original-stack-frame`)](https://github.com/vercel/next.js/blob/canary/packages/next/src/server/dev/next-dev-server.ts)
- [Next.js `build-data-route.ts` (`/_next/data/<buildId>/<route>.json`)](https://github.com/vercel/next.js/blob/canary/packages/next/src/server/lib/router-utils/build-data-route.ts)
- [Next.js `next.config.js` reference](https://nextjs.org/docs/app/api-reference/config/next-config-js)
- [Nuxt GHSA-wm8w-6qjm-cv43 / CVE-2026-71316 (`_payload.json` cache leak)](https://github.com/nuxt/nuxt/security/advisories/GHSA-wm8w-6qjm-cv43)
- [Vite build options (`build.manifest` → `.vite/manifest.json`, `build.sourcemap`)](https://vite.dev/config/build-options)
- [remix-run/remix#8589 (`.vite/manifest.json` served publicly)](https://github.com/remix-run/remix/issues/8589)
- [Create React App deployment docs (`build/`, `asset-manifest.json`, `static/js/main.<hash>.js`)](https://create-react-app.dev/docs/deployment/)
- [SvelteKit adapters](https://svelte.dev/docs/kit/adapters) and [sveltejs/kit#8791 (`output/client/_app/immutable/`)](https://github.com/sveltejs/kit/issues/8791)
- [Angular CLI `browser` output directory](https://stackoverflow.com/questions/77453565/angular-application-built-with-esbuild-use-browser-directory-as-output)
- [Gatsby caching docs (`public/page-data/`)](https://www.gatsbyjs.com/docs/how-to/previews-deploys-hosting/caching/)
- [Spring Boot actuator endpoints reference](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)
- [OpenID Connect Discovery 1.0 (`/.well-known/openid-configuration`, metadata fields)](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [RFC 9116 `security.txt` (`/.well-known/security.txt`)](https://www.rfc-editor.org/rfc/rfc9116.html)
- [Google Cloud ADC search order and file paths](https://cloud.google.com/docs/authentication/application-default-credentials)
- [mozilla/source-map (map fields, `sourceContentFor`, `hasContentsOfAllSources`)](https://www.npmjs.com/package/source-map)
- [source-map-explorer](https://github.com/danvk/source-map-explorer)
- [source-map-reconstruct](https://github.com/Bugatsec/source-map-reconstruct)
- [unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap)
- [Sentry — "Abusing Exposed Sourcemaps"](https://blog.sentry.security/abusing-exposed-sourcemaps/)
- [SurfaceCheckr — Next.js build output](https://surfacecheckr.com/learn/exposed-files/nextjs-build-output-secrets-exposed), [Spring actuator](https://surfacecheckr.com/learn/exposed-files/spring-actuator-exposed), [deploy artifacts](https://surfacecheckr.com/learn/exposed-files/deploy-artifacts-iac-output-exposed), [cloud/infra config files](https://surfacecheckr.com/learn/exposed-files/cloud-infra-config-files-exposed), [phpinfo/server-status/.DS_Store](https://surfacecheckr.com/learn/exposed-files/phpinfo-server-status-exposed), [database backups](https://surfacecheckr.com/learn/exposed-files/database-backup-exposed-web), [`.env` files](https://surfacecheckr.com/learn/exposed-files/env-file-exposed-publicly), [source maps](https://surfacecheckr.com/learn/leaked-secrets/source-maps-production-security)
- [Intruder — "Secrets in your Bundle(.js)": 5M apps, 42,000 tokens](https://www.intruder.io/research/secrets-detection-javascript) and [The Hacker News write-up](https://thehackernews.com/2026/01/why-secrets-in-javascript-bundles-are.html)
- [Intruder — 28,000 exposed `.git` repositories](https://www.intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up)
- [GitGuardian — State of Secrets Sprawl 2025](https://www.gitguardian.com/state-of-secrets-sprawl-report-2025) and [blog post](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2025/)
- [mdk22 — "Build Manifest Route Disclosure"](https://mdk22.github.io/patterns/build-manifest-route-disclosure/)
- [Faseel Research — "Unauthenticated Mass PII Leak & User Enumeration via Next.js Data Endpoints"](https://www.faseel.app/research/nextjs-ssg-unauthenticated-pii-leak)
- [opennextjs-cloudflare GHSA-rvpw-p7vw-wj3m (`/_next/image` SSRF, CVE-2025-6087)](https://github.com/opennextjs/opennextjs-cloudflare/security/advisories/GHSA-rvpw-p7vw-wj3m)
- [Plane GHSA-39gx-38xf-c348 (`/_next/image` SSRF via `remotePatterns`)](https://github.com/makeplane/plane/security/advisories/GHSA-39gx-38xf-c348)
- [p80n-sec — Next.js stack-frame extractor (`/__nextjs_original-stack-frame`)](https://github.com/p80n-sec/nextjs-Stack-Frame-Extractor)
- [nuclei-templates: `http/exposures/files` and `http/exposures/configs`](https://github.com/projectdiscovery/nuclei-templates/tree/main/http/exposures)
- [SecLists `Discovery/Web-Content/common.txt`](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt) and [`Common-DB-Backups.txt`](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/Common-DB-Backups.txt)
- [Acunetix — GraphiQL Explorer / Playground Enabled](https://www.acunetix.com/vulnerabilities/web/graphiql-explorer-playground-enabled/)
- [WhiteWebSecurity — docker-compose.yml exposed](https://www.whitewebsecurity.com/guides/docker-compose-exposed.html)
- [chs.us — bug bounty methodology, §10.20 Information Disclosure and the sensitive-path cheat sheet](https://chs.us/guides/bug-bounty/)
- [WordPress Exposure Checker (`wp-config.php.bak`)](https://cyberfurl.com/tools/wordpress-exposure-checker)
- [GCS static website hosting (`storage.googleapis.com/<bucket>`)](https://codesignal.com/learn/courses/gcp-core-compute-and-storage-services/lessons/gcs-static-website-hosting)
