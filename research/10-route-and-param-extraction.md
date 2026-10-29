# 10 — Route and parameter extraction: what we miss

*Written 2026-10-22. Every external claim carries a link to the primary source (the
upstream repo at the pinned commit, the vendor doc, the paper). Claims about our own
code cite `file:line`. Nothing here was measured by running a scan — the numbers are
the ones other people published, and §9 says plainly where no measurement exists.*

---

## 0. Where we actually are

Read before the tables, because several "gaps" below are narrower than they look.

| engine | file | what it reads | what it cannot see |
| --- | --- | --- | --- |
| jsluice (tree-sitter), cgo only | `internal/crawl/jsroutes.go:43` `jsluice.NewAnalyzer` → `GetURLs()` at `:94` | 8 node kinds driven by one query: `[(assignment_expression) (call_expression) (string)]` ([jsluice `url-matchers.go` @`0ddfab1`](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/url-matchers.go)) | `template_string` is **not** a `string` node, so no template literal reaches the `(string)` matcher — hence our own `(template_string) @t` query at `jsroutes.go:28` |
| our template-literal query | `internal/crawl/jsroutes.go:106` | backtick literals, `${…}` → `{}` (`templateLiteralPath`, `:134`) | a template with no substitution at all is not a path; `{}` is emitted verbatim |
| const folding | `internal/crawl/const_prop.go:53` `constPropRe` | `${CONST}` inside template literals only | **string concatenation is not folded** — `"/api/" + "v1"` and `base + "/x"` are untouched |
| jsluice's own collapsing | ([`tree.go`](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/tree.go) `CollapsedString`) | `binary_expression` → `left + right`, anything non-string → the literal `EXPR` | the result is thrown away by us at `jsroutes.go:126` |
| parameter extractor | `internal/crawl/extract_params.go:83` | `fetch` / `axios.<verb>` / `.open` call sites, 500-char window | every other client family; the window ends at the **first `)`** |
| Next.js / Nuxt | `internal/crawl/nextjs.go:70`, `:118` | `_buildManifest.js` / `_ssgManifest.js` keys, `__NEXT_DATA__`, `__NUXT__` | App Router's directory tree (§4) |
| GraphQL | `internal/crawl/graphql.go` | live introspection of a discovered endpoint | operations that live only in a bundle and never reach a live endpoint (§2, `gql`) |

Two facts from the upstream source that shape everything below:

1. **jsluice's generic call matcher already finds most client families.**
   `// other function calls with a URL-like argument` takes *any* `call_expression`
   whose first named argument `IsStringy()` and whose collapsed string passes
   `MaybeURL` ([source](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/url-matchers.go)).
   `IsStringy()` returns true for a node whose first byte is `"`, `'` or `` ` ``
   ([`tree.go`](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/tree.go)),
   so `ky.get('/api/users')`, `http.get('/api/hero')` and `useQuery('/api/users')`
   are all found — **as a URL**. What that matcher does *not* set is `Method`
   (the struct's `Method` is left empty), and it records the callee name in `Type`.
   So `ky.get('/x')` arrives at us as `URL=/x`, `Method=""`, `Type="ky.get"`.
2. **jsluice's `fetch` matcher hands us two fields we throw away.**
   The same file's fetch matcher fills `Headers` (from `init.headers`) and
   `ContentType` (`init.headers["content-type"]`)
   ([source](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/url-matchers.go)).
   `internal/crawl/jsroutes.go:98` reads only `match.URL`, `match.Method`, `match.Type`.
   The header names and the content type — the two cheapest facts about *what kind of
   parameter* a call carries — are already parsed and already discarded.

---

## 1. Master table

`offline-safe?` = can it run against a body we already hold, without executing the
target's JavaScript and without sending a new request.

| technique | what it finds that we do not | cost | offline-safe? | tool | citation |
| --- | --- | --- | --- | --- | --- |
| Keep jsluice's `Headers` + `ContentType` | the **request header names** (`X-API-Key`, `Authorization`, `X-Tenant`) and the **body media type** (`application/json` vs `x-www-form-urlencoded` vs `multipart/form-data`) on every `fetch` call site — already parsed, already discarded | ~20 lines: read `match.Headers` / `match.ContentType` in `jsroutes.go` and carry them onto the param row | **yes** | jsluice | [`url-matchers.go` @`0ddfab1`](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/url-matchers.go) |
| Callee-name → HTTP verb map | the **method** on every route row from `ky.post`, `http.delete`, `api.patch`, `useQuery`(GET), `useMutation`(POST) — today every one of these routes has an empty `Method` | one table `callee → verb` + a fallback "unknown" | **yes** | ours, on top of jsluice's `Type` | [ky's method shortcuts](https://github.com/sindresorhus/ky), [Angular `HttpClient`](https://angular.dev/guide/http/making-requests) |
| Generalise the param call-site regex | the **query keys and body keys** of `ky.get`, `http.get`, `api.get`, `client.query`, `useQuery` — the endpoint was already found; only its parameters were lost | replace the hard-coded alternation at `extract_params.go:83` with a verb-suffix + known-client regex | **yes** | ours | [TanStack `useQuery`](https://tanstack.com/query/v4/docs/framework/react/reference/useQuery), [wretch](https://github.com/elbywan/wretch) |
| Fold string concatenation | `"/api/" + "v1"` → `/api/v1` (jsluice already collapses this) and `const api="/application/x/"; api+"interface/remove"` → the real endpoint | extend `const_prop.go` past `${…}` to `binary_expression` | **yes** | jsluice `CollapsedString` + a const map | [ESORICS 2023 example](https://doi.org/10.1007/978-3-031-54129-2_26) |
| Keep the `EXPR` placeholder instead of discarding it | every concatenated route — **our own verifier is already written to hydrate `EXPR`** (`internal/crawl/verify_routes.go:212`,`:223`) but the extractor throws those rows away at `jsroutes.go:126`, so that code path is unreachable | one condition change + a `CandidateType` split | **yes** | ours | `internal/crawl/verify_routes.go:212` (local), [katana passes jsluice's URL through verbatim](https://github.com/projectdiscovery/katana/blob/dev/pkg/utils/jsluice.go) |
| Recover `gql` operations | the **operation name, the declared variables and their types** (`$id: ID!`) — a `gql` tag is a `template_string` node, so jsluice's `(string)` matcher never sees it and our GraphQL regex only sees `query Foo(...)` | one extra tree-sitter query `(call_expression function: (identifier) @fn (arguments (template_string) @q))` filtered on `@fn == "gql"` | **yes** | jsluice `Query` | [`graphql-tag` README](https://github.com/apollographql/graphql-tag), [GraphQL variable definitions](https://graphql.org/learn/queries/#variable-definitions) |
| Persisted-query hash detection | the **operation id and its SHA-256** in `extensions.persistedQuery.sha256` — a hashed operation has no query text at all, so no regex can recover the operation | regex for `"sha256":"<64 hex>"` next to `"operationName":"…"` | **yes** | ours | [Apollo `PersistedQueryLink`](https://www.apollographql.com/docs/react/api/link/apollo-link-persisted-queries), [Apollo persisted queries](https://www.apollographql.com/docs/react/data/persisted-queries) |
| Classify the *value* of a parameter | whether a param is a **UUID / int / enum / date / hash** — the classifier already exists in `internal/crawl/observed.go` (`KindInt`, `KindUUID`, `KindSlug`, `KindEmail`, `KindToken`) but is only applied to crawled URLs, never to parameters | reuse `classifyValue` on the literal next to the key; add `KindDate`/`KindHash` | **yes** | ours + katana's segment patterns | `internal/crawl/observed.go:19-25` (local), [katana's `{uuid}`,`{sha256}`,`{sha1}`,`{md5}`,`{oid}`,`{hex}`,`{date}`,`{ts}`,`{num}`](https://github.com/projectdiscovery/katana/blob/dev/pkg/utils/urlfingerprint.go) |
| Bind the method to the endpoint | today `method` and `endpoint` are stored on the param row but the row's **primary key is `(scan_id, host, param_name, source_url)`** — two endpoints sharing a param name collapse to one row, and the first one wins | change the `scan_params` primary key to include the endpoint | **yes** | ours | `internal/platform/store_migrate.go:73-80` (local), [OpenAPI's uniqueness rule](https://spec.openapis.org/oas/v3.0.3.html#parameter-object) ("a unique parameter is defined by a combination of a *name* and *location*") |
| Follow `serviceWorker.register()` / `new Worker()` | the **service-worker script and every web-worker script** — scripts no HTML link points at, and therefore never fetched, never scanned | one AST query + reuse the existing `scanJS` path | **yes** | ours | [MDN `register()`](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorkerContainer/register), [MDN `Worker`](https://developer.mozilla.org/en-US/docs/Web/API/Worker/Worker) |
| Analyse a route candidate that is actually JavaScript | a route row that resolves to a `.js` file (a service worker, a lazily loaded chunk named only in a manifest) is **GET-verified but never analysed as JavaScript** — `verify_routes.go` never calls `scanJS` | feed the verified body back into `scanJS` | **yes** | ours | `internal/crawl/verify_routes.go` (local), [katana's `-jc` behaviour](https://github.com/projectdiscovery/katana) |
| Framework route tables from the bundle | React Router's `createBrowserRouter([{path:"/admin/:id"}])`, Angular's `RouterModule.forRoot([{path:'admin'}])`, Nuxt's `__NUXT__` route table — **the path strings are plain literals in the bundle and we already record them as routes**, but with no route-vs-API distinction | a `CandidateType` for "declared route"; no new fetch | **yes** | [React Router routing](https://reactrouter.com/start/data/routing), [route-extractor](https://github.com/invisicat/route-extractor) (source-tree only — not usable black-box) |
| OpenAPI parameter metadata | the four parameter **locations** (`path`, `query`, `header`, `cookie`) plus `required`, the schema `type`/`format`, and the request-body media type — the vocabulary a recon inventory should use | we already collect OpenAPI specs in `internal/evidence`; align the JS-derived rows to the same vocabulary | **yes** | OpenAPI 3.0.3 | [OpenAPI Parameter Object](https://spec.openapis.org/oas/v3.0.3.html#parameter-object) |
| Headless render stage | endpoints that exist only after execution — the one class static analysis provably cannot reach (§9) | a browser process per target; **not** offline-safe; **excluded by policy** (`research/05-js-analysis-depth.md` §8) | **NO** | katana `-headless` | [katana README](https://github.com/projectdiscovery/katana), [OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/) |

---

## 2. The client families we miss

### 2.1 The honest headline

We do **not** miss the *endpoints* of most client families — jsluice's generic
call matcher finds them. What we miss is the **verb**, the **parameters**, and the
**operation**. Our own code already stores the callee name in the route row
(`CandidateType`, `internal/crawl/jsroutes.go:98` → `internal/platform/store.go:395`),
so the family that produced each route is already on disk.

What is lost, per family:

| family | exact literal shape | found today? | what is lost | regex enough? |
| --- | --- | --- | --- | --- |
| **ky** | `ky('/api/user')`, `ky.get('/api/users/1')`, `ky.post(url, {json:{…}})`; `ky.extend({prefix:'/api/'})`, `ky.create({baseUrl:'/api/'})` | yes — `Type="ky.get"` | verb, body keys, the `prefix`/`baseUrl` base | **yes** for the verb + first-arg literal; the base URL needs the `extend`/`create` object read |
| **got / node-fetch / superagent** | `got(url)`, `got.post(url,{json})` | yes | verb, body | yes — but see the note below |
| **undici / native `fetch`** | `fetch(url, {method, headers, body})` | yes, with the verb | `headers` and `content-type` are parsed by jsluice and **dropped by us** | yes, and jsluice already did the parse |
| **@apollo/client** | `new ApolloClient({link: httpLink})`, `createHttpLink({uri:'/graphql'})`, `HttpLink({uri: GRAPHQL_URL})` | yes (the `uri` literal) | the **operation** (a `gql` template), the variables, the types | the endpoint yes; the operation needs an AST query |
| **graphql-request** | `request('/graphql', query)` | yes | the operation, the variables | same |
| **urql** | `createClient({url:'/graphql'})`, `useQuery({query: QUERY})` | yes | operation, variables | same |
| **persisted queries (APQ)** | request body `{"operationName":"GetUser","extensions":{"persistedQuery":{"sha256":"<64 hex>"}}}` | **no endpoint, no operation** | everything except the hash | the hash is a regex; the *operation* is server-side and unrecoverable |
| **wretch** | `wretch('/api/users').get().json()` | yes | verb — the verb is a *chained* `.get()` on the previous call, a separate `call_expression` whose receiver is the wretch call | yes, with a two-call pattern |
| **SWR** | `useSWR('/api/users', fetcher)` | yes | verb (implicit GET), the `fetcher`'s own URL if it differs | yes |
| **react-query / TanStack** | `useQuery({queryKey:['/api/users'], queryFn: () => fetch('/api/users')})`, `useMutation({mutationFn:…})` | yes | verb (GET vs POST vs PUT/DELETE), the `variables` object | yes |
| **Angular `HttpClient`** | `http.get('/api/config')`, `http.post('/api/config', newConfig)`, `http.get('/api/config', {params:{filter:'all'}})` | yes — `Type="http.get"` | verb; and **the `params:` object is invisible to our query-key regex** — Angular puts query params in an object literal, not in `?k=v` | yes |
| **Vue axios wrapper** | `const api = axios.create({baseURL:'/api'}); api.get('/users')` | yes | verb; the `baseURL` prefix | yes |
| **SvelteKit `load`** | `export function load({fetch}) { const res = await fetch('/api/x') }` | yes | nothing much — it is a plain `fetch` | yes |
| **Next.js server actions** | `"use server"` at the top of a module; the client calls an **action id**, not a URL | **no** | the whole thing — an action id is an opaque hash and the endpoint is a POST to the server's own action route | **no** — needs the action-id → route resolution the framework does server-side |
| **Remix loaders / actions** | `export async function loader(){ const res = await fetch("https://api.github.com/gists") }` | yes (the API URL) | the *page* route the loader serves — that is `app/routes/*.tsx`, a file tree, not a bundle | the API URL yes; the page route no (§4) |
| **Nuxt `$fetch` / `useFetch` / `useAsyncData`** | `useFetch('/api/items')`, `$fetch('/api/items')` | yes — `Type="useFetch"` | verb; `useFetch`'s second argument (options) can carry `method`/`query`/`body` | yes |
| **tRPC** | `httpBatchLink({url:'/api/trpc'})`, `createTRPCProxyClient({links:[httpBatchLink({url})]})` | the **base** `/api/trpc` yes | the **procedure path** (`post.byId`) — it is assembled at runtime from the proxy, so it is not a string in the bundle | the base yes; the procedure no — it is derived from the *router* definition on the server |

**Sources for the shapes above** (the primary doc for each family):
[ky](https://github.com/sindresorhus/ky) ·
[wretch](https://github.com/elbywan/wretch) ·
[Angular `HttpClient`](https://angular.dev/guide/http/making-requests) ·
[@apollo/client `HttpLink`/`PersistedQueryLink`](https://www.apollographql.com/docs/react/api/link/apollo-link-persisted-queries) ·
[`graphql-tag`](https://github.com/apollographql/graphql-tag) ·
[urql](https://formidable.com/open-source/urql/) ·
[SWR](https://swr.vercel.app/) ·
[TanStack `useQuery`](https://tanstack.com/query/v4/docs/framework/react/reference/useQuery) ·
[Nuxt `useFetch`](https://nuxt.com/docs/4.x/api/composables/use-fetch) ·
[tRPC `httpBatchLink`](https://trpc.io/docs/client/links/httpBatchLink) ·
[Next.js server actions](https://nextjs.org/docs/13/app/api-reference/functions/server-actions) ·
[Remix loaders](https://remix.run/docs/en/main/guides/data-loading) ·
[undici](https://undici.nodejs.org/).

**Note on `got` / `superagent` / `node-fetch`.** These are Node libraries. They do
not appear in a *browser* bundle; they appear in a server-side render bundle
(Next.js server chunks, a Remix server build). A black-box crawler that only
fetches what the browser fetches will rarely see them. `undici` is the other side
of the same coin: Node's built-in `fetch` *is* undici ([undici docs](https://undici.nodejs.org/)),
but in a browser bundle the name is `fetch`, which we already handle. So the
"Node client families" row is worth **one** regex, not five — `ky`, `wretch`,
`superagent` and `got` are worth supporting because they *are* bundled for the
browser (ky and wretch are browser-first), and `got`/`superagent`/`node-fetch`
are worth a cheap string match in case a target ships an SSR chunk.

### 2.2 The GraphQL operation, specifically

This is the single biggest gap in the table, because the GraphQL operation *is* the
API. Three shapes, three recoveries:

1. **`gql` template tag** — `` const GET_USER = gql`query GetUser($id: ID!) { user(id: $id) { id name } }` ``.
   `graphql-tag` documents `gql` as "a JavaScript template literal tag that parses
   GraphQL query strings into the standard GraphQL AST"
   ([README](https://github.com/apollographql/graphql-tag)). In tree-sitter's
   JavaScript grammar that is a `template_string` node — which is why jsluice's
   `(string)` matcher never sees it, and why our own template query
   (`jsroutes.go:28`) sees it but does not look inside.
   **Recovery:** one query — `(call_expression function: (identifier) @fn arguments: (template_string) @q)` — and then a GraphQL-shaped read of `@q`.
2. **`__typename` blocks** — Apollo Client's default `addTypename` transform injects
   `__typename` into every selection set, so a bundle's GraphQL text is dense with
   `__typename` and a naive "the file mentions `__typename`, so it is GraphQL"
   heuristic fires on any file that ships an Apollo client. Our
   `graphqlEndpointLiteral` (`extract_params.go:255`) instead looks for a quoted
   literal containing `graphql` or `gql` — which fires on `import X from './user.graphql'`
   and makes the endpoint `./user.graphql`. That is a false endpoint.
3. **Persisted queries** — the client sends `extensions.persistedQuery.sha256`
   ([Apollo `PersistedQueryLink`](https://www.apollographql.com/docs/react/api/link/apollo-link-persisted-queries));
   the *query text is never in the bundle*. The best a recon tool can do is record
   the hash and the `operationName`, and mark the operation as **not recoverable**.
   Claiming otherwise would be invention.

---

## 3. Endpoint literals that are not strings

| form | shape | who recovers it | how the unknown part is represented |
| --- | --- | --- | --- |
| template literal with expressions | `` `/api/v1/${id}/orders` `` | **we do** (`jsroutes.go:106`); jsluice does not — `CollapsedString()` on a `template_string` returns the whole placeholder `EXPR` and jsluice then drops all-`EXPR` URLs ([source](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/tree.go)) | we emit `{}`; jsluice emits `EXPR` and then discards it |
| string concatenation | `"/api/v1/" + id` | jsluice → `/api/v1/EXPR`; **we discard it** (`jsroutes.go:126`) | `EXPR` |
| concat of two literals | `"/api/" + "v1"` | jsluice collapses it to `/api/v1` and it survives — jsluice's `CollapsedString` concatenates two `string` nodes ([source](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/tree.go)) | concrete |
| concat of a constant and a literal | `const api="/application/iuT6ei/"; fetch(api + "interface/remove/handle")` | **nobody in the open-source set.** The published static-analysis work resolves exactly this shape | resolved |
| `new URL("/x", base)` | `new URL("/api/v1", BASE)` | jsluice's query does not include `new_expression`, but the **string literal** `"/api/v1"` is matched by the `(string)` matcher and passes `MaybeURL` (it starts with `/`) — so we already get it, unbound | concrete |
| `String.raw` | `` String.raw`/api/${x}` `` | it is still a `template_string` node, so our template query catches it; the tag call itself reaches jsluice's generic matcher, whose `CollapsedString` collapses the template to `EXPR` and jsluice drops it. `String.raw` is "the only built-in template literal tag" ([MDN](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/String/raw)) | `{}` for us |
| computed path | `routes[kind]`, `ROUTES[kind]` | needs the object literal bound to its name — a const-folding pass, not a regex | the *set* of possible values, if folded |
| relative path without a leading slash | `fetch("api/users")` | jsluice's `MaybeURL` only lets a bare path through when it starts with `/` or has a dotted file extension ([`maybeurl.go`](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/maybeurl.go)) — `api/users` is rejected | missed |

**The concatenation-of-a-constant case is the one to fix first.** It is the shape
the published research uses as its worked example, and it is exactly what a
modular API client looks like:

```js
const api = "/application/iuT6ei/";
await fetch(api + "interface/remove/handle", { method: "POST", body: JSON.stringify(params) });
```

([ESORICS 2023 / JISA 2024, §"Dead or alive"](https://doi.org/10.1007/978-3-031-54129-2_26);
the vendor's summary reproduces it as a real WordPress-plugin pattern
([SolidPoint](https://solidpoint.net/key-tech/))). Our `const_prop.go` folds
`${CONST}` inside template literals only (`const_prop.go:53`); a binary
concatenation is untouched, so the endpoint we record is the *prefix*
`/application/iuT6ei/` and the real endpoint `/application/iuT6ei/interface/remove/handle`
is never seen.

---

## 4. Route definitions, not request calls

**Which of these are recoverable from a bundle at all?**

| framework | how the route is declared | recoverable from the served bundle? |
| --- | --- | --- |
| React Router v6 | `createBrowserRouter([{ path: "/admin/:id", … }])` or `<Route path="/admin/:id">` | **Yes** — the route objects are literals in the bundle. The path string starts with `/`, so jsluice's `(string)` matcher and `MaybeURL` already accept it and we already record it as a route. Our `extractPathParams` regex (`extract_params.go:675`) already turns `:id` into a `path` param with the template as the endpoint |
| Next.js **pages** router | `_buildManifest.js` — `self.__BUILD_MANIFEST` maps `"/career"` to its chunks | **Yes** — `nextjs.go:70` already reads it; [`thankunext` evaluates the manifest in a headless browser to read the variable](https://github.com/c3l3si4n/thankunext) |
| Next.js **app** router | the **directory tree is the route** (`app/users/[id]/page.tsx` → `/users/[id]`) | **Partly.** The tree lives in the build output, not in a public manifest of the kind `_buildManifest.js` is; the client bundle carries the *rendered* tree in the RSC payload. `nextjs.go` reads the `"page"`/`"path"` keys of a hydration blob (`nextjs.go:143`) and the app-router dynamic-segment spelling `[id]` is already in its key regex (`nextjs.go:70`) |
| Nuxt `pages/` | the directory tree; the client route table is in the Nuxt payload | **Yes, partly** — `window.__NUXT__` is already read (`nextjs.go:118`) |
| Angular | `RouterModule.forRoot([{ path: 'admin', component: AdminComponent }])` | **Yes** — the paths are plain literals in the bundle, so they are already recorded as routes |
| SvelteKit `+page.svelte` | the directory tree under `src/routes/`; `[org]`, `[...rest]`, `[[optional]]`, and matchers `[page=fruit]` are the parameter syntax ([SvelteKit advanced routing](https://svelte.dev/docs/kit/advanced-routing)) | **The served bundle does not carry the tree** — the route ids are a build artifact of the client build. The *parameter syntax* is a SvelteKit convention, not an HTTP route shape, so a bundle-scan cannot see `[org]` as a route segment |

**What the tools do.**

- `thankunext` — Next.js only; it *evaluates* `_buildManifest.js` in a headless
  browser and reads `self.__BUILD_MANIFEST` out of the page, then downloads every
  chunk the manifest names ([README](https://github.com/c3l3si4n/thankunext)).
  We do the equivalent by parsing the manifest text (`nextjs.go`).
- `LinkFinder` — a **regex over quoted strings**, beautified first, with four
  alternatives: an absolute URL, a path starting with `/`/`../`/`./`, a relative
  endpoint with an extension, and a "REST API (no extension)" path of 3+ characters
  ([`linkfinder.py`](https://github.com/GerbenJavado/LinkFinder/blob/master/linkfinder.py)).
  Note the delimiter is **only `"` and `'`** — a template literal is invisible to it.
- `SecretFinder` — the same idea with a secret-detection regex set, not a route set
  ([`SecretFinder.py`](https://github.com/m4ll0k/SecretFinder/blob/master/SecretFinder.py)).
- `route-extractor` — **reads a project directory**, not a served bundle: it detects
  Next.js App/Pages Router by the presence of `app/` or `pages/`, and uses
  `@babel/parser` + `@babel/traverse` to read React Router `<Route>` elements and
  `createBrowserRouter` configuration ([README](https://github.com/invisicat/route-extractor)).
  It is a *source-tree* tool. A black-box scanner cannot use it — but its **output
  shape** is the right one for us: `{path, component, dynamic, catchAll}`.
- `gau` — **no JavaScript parsing at all.** It fetches known URLs from the Wayback
  Machine, Common Crawl, AlienVault OTX and URLScan ([README](https://github.com/lc/gau)).
  It is a passive-archive comparator, not a JS extractor.
- `ParamSpider` — mines **URLs with parameters out of the Wayback Machine**, and
  reports GET/POST parameter names ([README](https://github.com/devanshbatham/ParamSpider)).
  Again archives, not bundles.

**The gap that matters for us.** A route declared by a router is a *page* route, not
an API route, and today it lands in the same table (`Kind: "route"`) as an API
endpoint, unlabelled. `extractPathParams` already recognises `:id` and `{id}` and
produces a `path`-typed param with the template as the endpoint
(`extract_params.go:672`) — but only when the placeholder is followed by `/` or `}`
(`extract_params.go:675`), so React Router's optional segment `:id?` is missed, and
SvelteKit's `[id]`/`[...rest]` are not recognised at all.

---

## 5. Workers and service workers

**What they are.** `navigator.serviceWorker.register('/sw.js')` names an external
script that "can intercept network requests for pages within its scope" and is
served at a URL that no HTML link points at
([MDN `register()`](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorkerContainer/register)).
`new Worker('/w.js')` does the same for a web worker; a worker can pull in further
scripts with `importScripts(...)`.

**What a link-following crawler misses.** Everything inside those files. A service
worker's `fetch` handler routinely carries the API base URL, the cache-name
strings, the offline-fallback endpoint, and the headers the app sends.

**Who follows them.**

| tool | behaviour |
| --- | --- |
| **katana** | `-jc` reads URL-shaped literals out of served JavaScript, so `/sw.js` appears as an *endpoint* and gets enqueued like any other found URL. But katana does not model the SW/Worker **relationship**: the file is treated as an ordinary URL, and a `new Worker(...)`/`importScripts(...)` argument is just another literal. ([katana README](https://github.com/projectdiscovery/katana)) |
| **katana `-headless`** | a browser registers the service worker itself, so the script is fetched — but for the browser's sake, not the crawler's |
| **LinkFinder / SecretFinder** | no. They read the file the user hands them ([`LinkFinder`](https://github.com/GerbenJavado/LinkFinder), [`SecretFinder`](https://github.com/m4ll0k/SecretFinder)) |
| **our scanner today** | **no.** A grep of `internal/` for `serviceWorker`, `new Worker`, `SharedWorker` and `importScripts` returns nothing. But the *literal* `/sw.js` **is** recorded as a route candidate (jsluice's `(string)` matcher, `MaybeURL("/sw.js")` → starts with `/` → accepted), and the route verifier GETs it — **and the body is never analysed as JavaScript**, because `internal/crawl/verify_routes.go` never calls `scanJS` (the only `scanJS` call sites are in `crawl.go:1029`, `:1087`, `:1147`, `:1289`) |

So the situation is: **we fetch the service worker and throw its contents away.**
That is a two-line fix with an unusually good ratio — the script is already being
fetched; only the analysis is missing.

**The measured write-up.** There is no published measurement of service-worker
discovery yield that I can find. The nearest published data is about endpoint
discovery in general (§9) and about `Service-Worker-Allowed` as a scope-widening
header ([MDN](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorkerContainer/register)).
I am not going to invent a number for it.

**A caution worth recording.** A service worker is a script the *browser* will
execute with the origin's privileges, and MDN flags the registration URL as an
"injection sink" and a possible XSS vector. Fetching it is a GET, which is what we
already do for every route candidate; there is no new risk in reading it, and no
reason to execute it.

---

## 6. The parameter inventory a recon tool can build

### 6.1 The vocabulary

The reference vocabulary for a request parameter is OpenAPI's, and it is worth
adopting verbatim because we already collect OpenAPI specs in `internal/evidence`:

> There are four possible parameter locations specified by the `in` field:
> *path* … *query* … *header* … *cookie*
> ([OpenAPI 3.0.3, Parameter Object](https://spec.openapis.org/oas/v3.0.3.html#parameter-object))

plus the request body, whose media type distinguishes `application/json`,
`application/x-www-form-urlencoded` and `multipart/form-data`
([same spec, Request Body Object](https://spec.openapis.org/oas/v3.0.3.html#request-body-object)).

GraphQL adds a seventh kind: a **variable** with a **declared type** and a
**required flag** — `query HeroNameAndFriends($episode: Episode = JEDI)`, where "the
variable definitions … lists all of the variables, prefixed by `$`, followed by their
type" and "if there isn't a `!` next to the `Episode` type, it's optional"
([GraphQL: variable definitions](https://graphql.org/learn/queries/#variable-definitions)).

### 6.2 The fields, and what each is good for

| field | where it comes from | what it is good for |
| --- | --- | --- |
| **name** | the literal key | the inventory itself; the thing a later test iterates over |
| **location** — `path` \| `query` \| `body` \| `header` \| `cookie` | the call shape (URL segment vs `?k=` vs object key vs `headers:` object vs `credentials`) | decides *where* a value goes, which decides what a later test can even vary. OpenAPI's four `in` values are the canonical set |
| **method** | the callee's verb (`fetch` + `method:`, `axios.post`, `ky.post`, `http.delete`, `useMutation`) | GET vs POST changes what a parameter means (`id` in a query string vs a body field) and what a later test is allowed to try |
| **endpoint** | the call's URL literal | binds the parameter to a route; without it a name is a guess |
| **body shape** | the request object literal | a body field's siblings, so a later test can build a *valid* body instead of a lone key |
| **declared type** | GraphQL `$id: ID!`, OpenAPI `schema.type`/`format`, Angular's `http.get<Config>` generic | tells a later test whether to send `42`, `"42"`, or a UUID — the difference between a 400 and a 200 |
| **required** | GraphQL `!`, OpenAPI `required: true`, Angular `params` being mandatory | prioritisation: a required parameter is the one a test must supply |
| **value shape** | the literal next to the key, classified | see §7 |
| **media type** | jsluice's `ContentType` for `fetch`; `JSON.stringify` vs `FormData` vs `URLSearchParams` | separates a JSON body from a form body from a multipart upload — three different test surfaces |
| **header name** | jsluice's `Headers` map on a `fetch` call | names the auth surface (`X-API-Key`, `Authorization`) — and the *values* are already secret-scanned elsewhere |
| **evidence** | the source file URL, and the byte offset of the literal | lets a human go back to the bundle without re-crawling; without it the inventory is not auditable |

### 6.3 What our extractor gets wrong today, in one paragraph

`extract_params.go:83` matches only `fetch`, `axios.<verb>` and `.open`, so a
`ky.post`, `http.put` or `useMutation` contributes **no** params at all — even
though jsluice already found its endpoint. Inside a matched call, the argument
window is `[^)]{0,500}`, which ends at the **first `)`** — so
`fetch(getUrl(), {method:'POST'})` yields the window `getUrl(` and nothing else,
and a 500-character cap silently truncates any call whose earlier arguments are
long. The body-key set is de-duplicated **by name alone**
(`extract_params.go:118` `bodySeen[name]`), so the same key under two endpoints
keeps only the first — and the store cannot hold both anyway, because
`scan_params`' primary key is `(scan_id, host, param_name, source_url)`
(`internal/platform/store_migrate.go:73-80`). Query keys found *outside* any
recognised call are added with an empty method and endpoint
(`extract_params.go:135-137`), which is honest but means the same name appearing
in three places yields one row.

---

## 7. What a recon tool should record about a parameter

The goal is stated in the task: so that a later, human-authorised test does not
have to re-fetch the page. That means the record must be **complete enough to
build the request** and **honest enough that nothing in it is invented**.

The minimum record:

1. **name** — the literal key.
2. **location** — `path` \| `query` \| `body` \| `header` \| `cookie`, plus
   `body:json` / `body:form` / `body:multipart` when it is a body.
   (OpenAPI's four `in` values plus the request body's media type.)
3. **method** — the verb of the call the parameter was read from.
4. **endpoint** — the route template, with its own placeholders preserved
   (`/orders/{orderId}`), not the resolved URL.
5. **declared type** — GraphQL variable type, OpenAPI schema type/format, or
   "untyped" when the bundle does not say.
6. **required** — yes/no/unknown.
7. **value shape class** — one of: `uuid`, `int`, `enum`, `date`, `hash`,
   `token`, `email`, `slug`, `free`. **A class, never the value** — except where
   the value is itself the point (an id), and even then only the class is stored.
8. **the evidence** — the file the literal came from, and the exact literal text
   that produced the classification, so a human can re-check the judgement without
   re-crawling.

**The classifier already exists.** `internal/crawl/observed.go` has
`KindInt`, `KindUUID`, `KindSlug`, `KindEmail`, `KindToken` (`observed.go:19-25`),
`classifyValue` (`:48`) and `KindFromPlaceholderName` (`:130`), and
`verify_routes.go` uses it to hydrate route templates with values the target's own
URLs already used. **It is applied to crawled URLs, never to parameters.** The
extension is to run the same classifier over the literal sitting next to a
parameter key — and to add the two classes we lack:

- **date** — katana's `{date}` (`^\d{4}-\d{2}-\d{2}$`) and `{ts}`
  (`^\d{10}(\d{3})?$`) ([`urlfingerprint.go`](https://github.com/projectdiscovery/katana/blob/dev/pkg/utils/urlfingerprint.go)).
- **hash** — katana's `{sha256}`, `{sha1}`, `{md5}`, `{oid}` (24 hex), `{hex}`,
  each with a `containsHexLetter` guard so that a pure-numeric 8+ digit string
  falls through to the timestamp/numeric rule instead of being read as hex
  ([same file](https://github.com/projectdiscovery/katana/blob/dev/pkg/utils/urlfingerprint.go)).
  We have no hash kind today, and a 64-hex string currently matches our
  `observedTokenRe` (`[A-Za-z0-9_-]{24,}`, `observed.go:32`) — i.e. **a SHA-256
  is currently classified as a token**, which is the wrong advice for a later test.
- **enum** — a value drawn from a small closed set in the same file (a
  `const STATUSES = ['pending','active','closed']`-style literal). We have no
  enum kind; a lowercase word currently falls into `KindSlug`
  (`observedSlugRe`, `observed.go:32`).

**What must not be recorded.** The *value* of a parameter that is a credential
(a token, an API key, a session id) — that is a secret, and it belongs in the
secrets table with its own detectors and its own never-mask rule. The parameter
inventory records the **shape**; the secrets layer records the **value**.

---

## 8. The EXPR question — keep the placeholder, or discard the route?

**The question.** `jsroutes.go:23` defines `jsluiceExprToken = "EXPR"` and
`plausibleRoute` (`:119-130`) rejects **any** candidate that contains `EXPR`
anywhere: "Such a path is not a route a server can serve, so recording it produces
a candidate that is guaranteed dead while looking exactly like a real finding."
Should that stand?

**The evidence says: no — discard is wrong, and our own code already disagrees
with itself.**

1. **Our verifier is written to hydrate `EXPR` — and that code path can never
   fire.** `internal/crawl/verify_routes.go:212`:
   ```go
   var tmplPlaceholderRe = regexp.MustCompile(`\{\}|EXPR|:[a-zA-Z_][a-zA-Z0-9_]{0,30}|\{[a-zA-Z_][a-zA-Z0-9_]{0,30}\}`)
   ```
   and `:219-233` maps both `{}` and `EXPR` to `KindInt`, then substitutes an
   observed exemplar or the default `"1"` (`observed.go:39`). The comment at
   `:214-218` states the intent plainly: "Seeing `\"1\"` rather than `:id` in the
   probe means servers route-recognise the request instead of handing it to their
   404 page or an auth redirect with a junk segment."
   **The extractor refuses to produce a single `EXPR` route, so the verifier's
   `EXPR` branch is dead code.** The template-literal path *does* produce `{}`
   routes (`jsroutes.go:159`), and those are hydrated and probed — which is why
   the `{}` branch is live and the `EXPR` branch is not. The two placeholder
   spellings are handled inconsistently for no stated reason.
2. **The published state of the art resolves rather than discards.** The
   peer-reviewed static-analysis work's own comparison table marks "URLs built
   from variables in dead code" as **No** for regex URL matching and **Yes** for
   static analysis ([ESORICS 2023 / JISA 2024](https://doi.org/10.1007/978-3-031-54129-2_26);
   [summary](https://solidpoint.net/key-tech/)). The mechanism is *multi-pass*
   value tracking — variables, function arguments, return values, `this` in
   classes — over up to five levels of call chain, visiting dead code as well.
   We do not have that machinery, but "resolve" and "discard" are not the only two
   options.
3. **The comparable tools keep it.** katana passes jsluice's URL through
   **verbatim** — `Endpoint: url.URL`, no filtering
   ([`pkg/utils/jsluice.go`](https://github.com/projectdiscovery/katana/blob/dev/pkg/utils/jsluice.go)),
   so `/api/v1/EXPR` reaches katana's output and is probed. jsluice itself only
   drops URLs that are *entirely* `EXPR` ("Look for URLs that are entirely made up
   of EXPR replacements and skip them", [source](https://github.com/BishopFox/jsluice/blob/0ddfab153e06/url-matchers.go)),
   i.e. it deliberately keeps the partially-known path.
4. **The cost of discarding is measurable in our own pipeline.** Every
   concatenated route is a route we will not find. The most common modern
   endpoint shape — `` `/api/v1/${id}/orders` `` — is a *template literal*, which
   we already turn into `/api/v1/{}/orders` and hydrate; but the equally common
   `"/api/v1/" + id` is a *concatenation*, and it is thrown away at `jsroutes.go:126`.
   Two spellings of the same endpoint, one kept, one dropped.

**The recommendation.** **Keep the placeholder — but stop calling the result a
route.**

- Keep the candidate, with the placeholder intact (`/api/v1/EXPR/orders`).
- Give it its own `CandidateType` (`routeTemplate`), so it is distinguishable
  from a concrete route in the store and in the exports — the same split the
  template-literal path already has (`"templateLiteral"`, `jsroutes.go:113`).
- **Do** put it in the GET-verification queue, but let the hydrator substitute the
  placeholder *first* — it turns `/api/v1/EXPR/orders` into `/api/v1/1/orders`
  (`verify_routes.go:219-233`) — and let the soft-404 baseline
  (`verify_routes.go:30-45`) decide whether the server route-recognises it. Never
  probe the literal `EXPR`.
- **Do** put it in the *parameter* inventory: the placeholder position **is** the
  path parameter, and it is the one thing the IDOR sweep would need.
- Use **one** placeholder spelling. `{}` and `EXPR` mean the same thing and are
  handled by two different code paths today; pick one and let the verifier's
  `tmplPlaceholderRe` accept both (it already does).

---

## 9. The measurement problem

**Is there a published measurement of how many endpoints a JS-aware crawler finds
versus a link-following one?** Yes, but it is thin, and none of it compares
katana/gau/jsluice/LinkFinder against each other.

**What exists.**

| measurement | numbers | source |
| --- | --- | --- |
| Peer-reviewed static-JS endpoint discovery vs dynamic crawling | On OWASP Juice Shop: **36 server endpoints found by static analysis vs 13 by the best dynamic crawler**. On MyBB: **77 vs 68** (Arachni). On WebGoat: **78 by the best dynamic crawler vs 12 by static analysis** — the one case where dynamic wins, because WebGoat's client JS uses class inheritance and AMD bundlers beyond the analyser | [ESORICS 2023 Workshops, LNCS 14399, pp. 442–458](https://doi.org/10.1007/978-3-031-54129-2_26); journal version [JISA 82, art. 103746](https://doi.org/10.1016/j.jisa.2024.103746); the authors' own summary of the numbers is at [solidpoint.net/key-tech](https://solidpoint.net/key-tech/) |
| Commercial scanners on a 17-endpoint benchmark (14 hidden) | Acunetix, Burp Scanner, HCL AppScan, Detectify and PT BlackBox Scanner found **zero** of the hidden endpoints; the authors' prototype found **all 17** | same two sources |
| katana mode comparison on a **local fixture** (three planted endpoint classes, v1.6.1, `-d 4`) | HTML links 4/4 and the 3-hop depth chain 3/3 in every configuration; **JS-file literals 2/2 only with standard `-jc`** (0/2 in both headless runs); **runtime-DOM endpoint only in both headless runs** (not found in either browserless mode). No single configuration covered both classes. Wall time: standard p50 13.08 s vs headless p50 66.82 s — a **5.1× ratio** with non-overlapping ranges | [thunderbit.com/blog/katana-review](https://thunderbit.com/blog/katana-review) (author's own fixture; raw artifacts committed at [thunderbit-operations/scraper-benchmark](https://github.com/thunderbit-operations/scraper-benchmark/tree/main/tools/katana)) |
| What the *published* toolset compares | **nothing.** There is no benchmark that runs katana, gau, jsluice and LinkFinder over the same sites and counts route rows | — |

**What is therefore *not* claimed here.** No ranking of tools by yield. No
"LinkFinder finds N% more routes than jsluice". The only per-tool numbers in
circulation are the fixture above, the two benchmark applications in the papers,
and the fact that gau does not parse JavaScript at all
([gau README](https://github.com/lc/gau)) — which makes it a comparator for
*archives*, not for bundles.

**What we can measure ourselves, cheaply, with no code change.** The route row's
`CandidateType` is the **callee name** for every jsluice generic-call match
(`jsroutes.go:98` → `internal/platform/store.go:395`), and it is stored in
`scan_urls.candidate_type` (`internal/platform/store_migrate.go:67`). One query
over the estate answers, per target:

- which client families are in use (`ky.get`, `http.post`, `useQuery`, …);
- how many routes carry **no method** (i.e. came from a family we cannot map) versus
  how many came from `fetch` (which carries one);
- how many routes came from the template-literal path (`CandidateType =
  "templateLiteral"`) versus from a plain literal — a direct measure of how much of
  the estate is template-driven;
- and, by diffing against the `method` column, how many routes would gain a verb
  from one callee→verb table.

That is the honest, self-measurable version of "which families do we miss".

---

## 10. Files this would touch (described, not changed)

Nothing outside `research/` was modified.

| change | file | what it needs |
| --- | --- | --- |
| keep `EXPR` routes, split `routeTemplate` from `route` | `internal/crawl/jsroutes.go` (`:119-130`, `:106-115`) | stop rejecting `EXPR`; emit a distinct `CandidateType`; the verifier's hydration already handles it (`internal/crawl/verify_routes.go:212`) |
| fold string concatenation | `internal/crawl/const_prop.go` (`:53`) | extend past `${…}` to `binary_expression`; jsluice's `CollapsedString` already produces the collapsed form |
| bind the verb to the endpoint for every family | `internal/crawl/jsroutes.go` (`:98`) + `internal/crawl/extract_params.go` (`:83`) | a callee→verb map; keep jsluice's `Headers`/`ContentType` |
| analyse a route candidate that turns out to be JS | `internal/crawl/verify_routes.go` + `internal/crawl/crawl.go` | feed the verified body back through `scanJS`; this is what would pick up `/sw.js` |
| follow `serviceWorker.register` / `new Worker` | new file beside `internal/crawl/const_prop.go`, or a query in `internal/crawl/jsroutes.go` | one AST query; enqueue the script as a JS URL so the existing `scanJS` path handles it |
| carry the endpoint and method on a param row | `internal/platform/store_migrate.go` (`:73-80`) + `internal/platform/store_params.go` | the `scan_params` primary key must include the endpoint, or two endpoints' `id` still collapse |
| value-shape classes for params | `internal/crawl/observed.go` (`:19-25`) | add `KindDate`, `KindHash`, `KindEnum`; a 64-hex string is currently mis-bucketed as `KindToken` |
| GraphQL operation + variable types | `internal/crawl/extract_params.go` (`:144`, `:255`) | a `gql`-tag query; keep the declared type (`$id: ID!`) instead of only the name; fix the `./x.graphql` false endpoint |

---

## Assumptions

- "Our scanner" means the tree at `D:\JS_SCANNER` as read on 2026-10-22;
  `github.com/BishopFox/jsluice` is pinned at `v0.0.0-20240110145140-0ddfab153e06`
  (`go.mod:6`), so the jsluice behaviour quoted here is that commit's, not `main`'s
  (they agree on every point used above).
- The jsluice behaviours are read from the upstream source, not from running it;
  no scan was started and no target was probed.
- Where a number comes from a vendor's own summary of a paper (the SolidPoint
  page), the paper is cited as the primary source and the vendor page is cited as
  the place the number was read.
- "Offline-safe" means: runs against a body already held, executes no target
  JavaScript, and sends no new request. The render stage is the one technique in
  the master table that fails that test, and it is excluded on policy
  (`research/05-js-analysis-depth.md` §8, the goja/happy-dom CVEs).
