# 05 — Finding more in JavaScript than a regex pass does

*Written 2026-10-21. Every external claim below carries a link to the primary source
(pkg.go.dev, the upstream repo, the vendor doc, or the paper). Claims about our own
code cite `file:line`.*

## 0. Where we actually are

Two engines exist in the tree today, and they are not equivalent:

| Engine | Where | What it is |
| --- | --- | --- |
| jsluice (tree-sitter) | `internal/crawl/jsroutes.go:1` (`//go:build cgo`) | AST-aware URL extraction: `GetURLs()` plus a custom template-literal query at `jsroutes.go:106` |
| string-literal regex | `internal/crawl/jsroutes_nocgo.go:18` | `jsPathLiteral` — a regex over quoted strings, the "degraded" path the code itself calls "fewer routes" |

Everything else JS-shaped in the scanner is regex: `internal/crawl/extract_params.go:83`
(`fetch|axios.<verb>|.open` call capture), `extract_params.go:144` (GraphQL operation
regex), `extract_params.go:476` (webpack chunk manifests), `extract_params.go:643`
(Vite `/assets/`), `extract_params.go:672` (`/:param` templates), plus
`internal/crawl/nextjs.go` for the Next.js manifest and `__NEXT_DATA__`.

That split is the whole story of this document: **an AST pass and a regex pass disagree
on what a string means.** jsluice's own README says it plainly: "Rather than using
regular expressions alone, `jsluice` uses `go-tree-sitter` to look for places that URLs
are known to be used, such as being assigned to `document.location`, passed to
`window.open()`, or passed to `fetch()` etc."
([jsluice README](https://github.com/BishopFox/jsluice))

---

## 1. Master table — what each technique buys, and what it costs

| technique | what it finds that regex cannot | cost | offline-safe? | tool | citation |
| --- | --- | --- | --- | --- | --- |
| Tree-sitter call-site bucketing | Knows a URL is *the argument of `fetch`* vs *a random string*; attaches HTTP method, headers, content-type and body params to it | cgo dependency (`smacker/go-tree-sitter`); memory-heavy on minified vendor bundles — katana calls its jsluice mode "memory intensive" | **yes** — pure Go, no Node | jsluice | [pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice), [katana flags](https://github.com/projectdiscovery/katana) |
| XHR scope-climbing | Recovers `.setRequestHeader()` calls made *in another statement, inside a conditional*, by climbing to the enclosing function scope and matching the receiver name | one extra query + scope walk | **yes** | jsluice `url-match-xhr.go` | [Bishop Fox deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive) |
| Concatenation collapsing | `"/login?redirect=" + r + "&method=oauth"` → `/login?redirect=EXPR&method=oauth`; a regex sees only the first literal and loses `method=` | implemented in jsluice; we currently **discard** these (`plausibleRoute`, `internal/crawl/jsroutes.go:126`) | **yes** | jsluice `Node.CollapsedString` | [pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice) |
| Secret *pairing* + context | An AWS key **and** its secret emitted together, plus the whole enclosing object as context — the secret has no fixed prefix, so regex FP rate explodes | one query per matcher | **yes** | jsluice secret matchers | [deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive) |
| Key-name–driven secret patterns | Matches `apiKey`/`authToken` **by object key**, not only by value shape; patterns ship as JSON | patterns file + FP tuning | **yes** | jsluice `UserPatterns` / `ParseUserPatterns` | [pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice) |
| Export → import → use binding | Resolves `fetch(BASE + "/v1/users")` where `BASE` is imported from another module into one concrete endpoint; also separates *live* strings from *dead* exports | a scope/binding pass + cross-file index | **yes** | tree-sitter query API | [query syntax](https://tree-sitter.github.io/tree-sitter/using-parsers#pattern-matching-with-queries), [webpack scope hoisting](https://webpack.js.org/plugins/module-concatenation-plugin/) |
| Route manifests | Every route of a Next.js app, including routes whose chunk the crawler never loaded | one manifest fetch + parse | **yes** | thankunext | [thankunext](https://github.com/c3l3si4n/thankunext) |
| SSR hydration payloads | `__NEXT_DATA__` / `window.__NUXT__` carry the SSR data route and the client's own API calls | parse JSON out of HTML | **yes** | nextjs.go + Nuxt payload docs | [Nuxt payload](https://jsschools.com/nuxt/payload/), [thankunext](https://github.com/c3l3si4n/thankunext) |
| GraphQL operation extraction | Operation name + declared variables + endpoint literal = the exact replay body | regex today (`extract_params.go:144`); AST is exact | **yes** | ours + Apollo wire format | [Apollo request format](https://www.apollographql.com/docs/apollo-server/workflow/requests) |
| Service-worker / web-worker discovery | `navigator.serviceWorker.register('/sw.js')` names a script **no HTML link points at**; that script holds fetch handlers with hardcoded headers | one AST query, then fetch the script | **yes** | MDN + AST | [MDN ServiceWorker](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorker), [OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/) |
| WebAssembly data-section strings | Base URLs, staging hostnames, private IPs and licence-key checks compiled into a `.wasm` | magic-byte check + string pass; optional `wasm-objdump` | **yes** | WABT / WASM-Hunter | [OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/), [WASM-Hunter](https://github.com/Galaxy-sc/WASM-Hunter) |
| Source-map `sourcesContent` | The **pre-bundler original source**: real variable names, comments, and the credentials the minifier hid | fetch `.map` + JSON — **we already do this** | **yes** | mozilla/source-map | [source-map](https://github.com/mozilla/source-map), [VulnRadar check](https://vulnradar.dev/checks/sourcemap-sourcescontent-exposed) |
| Source-map `names` | The original identifier behind a mangled symbol (`a` → `apiKey`), and per-source byte attribution | decode base64-VLQ `mappings` | **yes** | source-map-explorer | [source-map-explorer](https://github.com/danvk/source-map-explorer) |
| String-array deobfuscation | The **whole string table** of a `javascript-obfuscator` bundle — endpoints, keys, error text | 4 deterministic steps (array → rotation → accessor → per-element decode) | **yes**, with one caveat (the rotation checksum is target arithmetic — §5) | javascript-obfuscator | [obfuscator README](https://github.com/javascript-obfuscator/javascript-obfuscator), [decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript) |
| Framework fingerprint | Tells you *where the route manifest lives* before you guess: `/_next/static/<buildId>/_buildManifest.js`, `/_nuxt/`, `main.*.js`+`chunk-*`, `/.svelte-kit/output/client/_app/` | a few byte checks per bundle | **yes** | ours (to build) | [Angular CLI bundles](https://bytehide.com/platform/shield/obfuscation/javascript/angular), [SvelteKit build output](https://github.com/sveltejs/kit/issues/4379), [thankunext](https://github.com/c3l3si4n/thankunext) |
| Vulnerable-library fingerprinting | The *exact version* of a known-vulnerable library in the bundle, with no package manifest | signature DB + JS-level regex; the npm tool is Node, the signatures are portable | **yes** | Retire.js | [retire.js](https://github.com/RetireJS/retire.js) |
| Runtime / headless browser | Values of runtime-computed URLs, DOM sinks, post-render XHRs | a browser process per target; memory, egress, and **execution of untrusted code** | **NO** — see §8 | DOM Invader / katana headless | [DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader), [katana](https://github.com/projectdiscovery/katana) |

---

## 2. What jsluice actually extracts, and its Go API

### 2.1 The four modes

`jsluice` has four modes — `urls`, `secrets`, `tree`, `query` — and accepts files as
arguments or one-per-line on stdin ([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)).
Output is JSONL: one JSON object per line, so `jsluice urls fetch.js | jq` works
([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)).

### 2.2 URLs: call sites, string literals, property names

The default matchers are defined in `url-matchers.go` at commit `0ddfab153e06`
([source](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/url-matchers.go)).
They are driven by a single tree-sitter query over
`[(assignment_expression) (call_expression) (string)]`
([source](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/url-matchers.go)),
which tells you the unit of analysis: **three node kinds, not a text scan.**

| matcher | node kind | what it binds |
| --- | --- | --- |
| `XMLHttpRequest.open(method, url)` | `call_expression` | method + URL + headers recovered by scope climb |
| `$.get / $.post / $.ajax` | `call_expression` | jQuery-specific ([source](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/url-match-jquery.go)) |
| `location = …`, `this.baseUrl = …` | `assignment_expression` | matched on the **property name** of the left-hand side (`location`, `this.url`, `this._url`, `this.baseUrl`, or any `*.href` / `*.src` / `*.location` suffix) |
| `location.replace(…)`, `window.open(…)` | `call_expression` | callee name + first string-ish argument |
| `fetch(url, init)` | `call_expression` | URL, `init.method`, `init.headers` map, `content-type` |
| any other call with a URL-ish first arg | `call_expression` | URL, `type` = the callee name |
| bare string literal | `string` | last-resort fallback (`type: "stringLiteral"`) |

The header recovery is the part a regex cannot do. From the Bishop Fox deep-dive:
the flow is to "look for `.open()` calls with at least two arguments", "check the first
argument is a valid HTTP method", "climb the syntax tree to find the containing scope
– usually a function definition", then "look for calls to `.setRequestHeader()` only
within that scope, on an object of the same name"
([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)). The
demonstration output is `{"url":"/api/EXPR?format=json","method":"GET","headers":{"Accept":"application/json","X-Env":"staging"},"type":"XMLHttpRequest.open"}`
— the `X-Env` header was set inside an `if` block
([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)).

### 2.3 Secrets: what is on by default, and what is not

Default secret matchers are AWS, GCP, Firebase and GitHub
([source](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/secret-matchers.go)).
Two generic matchers exist in the source but are **deliberately disabled** —
"disabled due to high false positive rate" and "disabled due to very high false
positive rate"
([source](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/secret-matchers.go)).
That is a useful calibration for us: upstream's authors decided that *key-name-only*
generic secret matching produces too much noise. The AWS matcher is the exception —
it pairs the key **and** the secret and emits the enclosing object as `context`
([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)).

Custom patterns are supplied as JSON (`--patterns` / `-p`) with `key` regex, `value`
regex, optional `object` sub-patterns and a `severity`
([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)).

### 2.4 The Go API — yes, it embeds, and it needs no Node

Everything below is from the package docs
([pkg.go.dev/github.com/BishopFox/jsluice](https://pkg.go.dev/github.com/BishopFox/jsluice)):

```go
analyzer := jsluice.NewAnalyzer([]byte(src))   // pure Go; cgo only for tree-sitter's C lib
analyzer.GetURLs()      // []*URL
analyzer.GetSecrets()   // []*Secret
analyzer.Query(q, fn)   // raw tree-sitter query over the whole file
analyzer.QueryMulti(q, fn)
analyzer.AddURLMatcher(jsluice.URLMatcher{Type: "string", Fn: func(n *jsluice.Node) *jsluice.URL {...}})
analyzer.AddSecretMatcher(jsluice.SecretMatcher{Query: "(pair) @match", Fn: func(n *jsluice.Node) *jsluice.Secret {...}})
analyzer.DisableDefaultURLMatchers()
jsluice.DecodeString(`foo\x3dbar`)   // "foo=bar" — hex/unicode/octal escapes
jsluice.ExpressionPlaceholder         // "EXPR"
```

`Node` gives us the tree, not just the text: `Type()`, `Content()`, `RawString()`,
`DecodedString()`, `CollapsedString()`, `IsStringy()`, `ChildByFieldName("key")`,
`Parent()`, `AsObject()`, `AsMap()`, `AsGoType()`
([pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice)).

Output structs are plain JSON-tagged Go structs, so we can embed them or re-emit them:
`URL{URL, QueryParams, BodyParams, Method, Headers, ContentType, Type, Source, Filename}`
and `Secret{Kind, Data, Filename, Severity, Context}`
([pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice)).

**No Node.js is required** — jsluice is a Go package and CLI; the JS grammar is
tree-sitter's C library, reached through `github.com/smacker/go-tree-sitter`
([pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice)). The CLI has a second
binary, `jsurls-sinks`, for sink extraction
([pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice/cmd/jsurls-sinks)).

**Cost note from the field:** katana ships `-jsl, -jsluice enable jsluice parsing in
javascript file (memory intensive)` as an *opt-in* alongside its cheaper `-jc, -js-crawl`
([katana](https://github.com/projectdiscovery/katana)). That is the realistic
calibration for a bulk scanner: jsluice is affordable, but not free, and it should
stay behind a flag.

---

## 3. The AST binding approach: export → import → use

### 3.1 What it buys that a regex pass cannot

1. **A whole endpoint instead of two literals.** `const API="https://api.x.com"` in
   one module and `fetch(API+"/v1/users")` in another. A regex pass sees
   `"https://api.x.com"` (a host) and `"/v1/users"` (a path) and never joins them; the
   binding pass produces the route `https://api.x.com/v1/users` *with* its method.
2. **The credential's provenance.** `import {KEY} from './cfg'` and
   `headers:{Authorization:"Bearer "+KEY}` — the binding says the literal in `cfg.js`
   is a credential *in use*, and names the file it came from. A regex sees a base64-ish
   string in `cfg.js` and a `"Bearer "` prefix in `main.js`, separately.
3. **Liveness.** An `export const DEAD="…"` that nobody imports is dead code; the same
   literal imported and used is live. This is a **precision** gain: it is the
   difference between "a string that looks like a route" and "a route this app calls".
4. **Route templates bound to their router.** `fetch(`${BASE}/orders/${tenantId}`)`
   where `tenantId` comes from the router's `/:tenantId` declaration — the binding
   ties the placeholder to the parameter the app itself declares.

### 3.2 Why the bundle case is easier than it looks

Webpack's `ModuleConcatenationPlugin` performs scope hoisting — it "concatenates the
scope of modules into one closure" and is on by default in production builds
([webpack docs](https://webpack.js.org/plugins/module-concatenation-plugin/)). The
practical consequence for a scanner: **inside a production bundle the modules are
already one scope**, so a single-file scope pass resolves most cross-module
constants. True cross-file binding is therefore only needed for (a) unbundled ESM
served directly, and (b) the module boundaries a source map can give us back.

### 3.3 Implementing it on top of jsluice

jsluice exposes the whole tree and the tree-sitter query engine, so binding is a
query problem, not a parser problem ([pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice),
[query syntax](https://tree-sitter.github.io/tree-sitter/using-parsers#pattern-matching-with-queries)).
The node kinds we need already exist in the JavaScript grammar's node types —
`import_statement`, `import_clause`, `import_specifier`, `export_statement`,
`export_clause`, `export_specifier`, `variable_declarator`, `identifier`
([tree-sitter-javascript node types](https://github.com/tree-sitter/tree-sitter-javascript/blob/master/src/node-types.json)).

Sketch:

```go
// 1. index exports:  (export_statement (export_clause (export_specifier name: (identifier) @exported value: (identifier))))
// 2. index imports:  (import_statement source: (string) @module
//                      (import_clause (named_imports (import_specifier name: (identifier) @imported
//                                                                     alias: (identifier)? @local))))
// 3. index consts:   (variable_declarator name: (identifier) @const value: (string) @value)
// 4. fold call sites: (call_expression function: (identifier) @fn arguments: ... )
// 5. substitute: BASE + "/v1/users"  ->  "https://api.x.com" + "/v1/users"
```

The substitution step is where a **bundle-level const-fold** is the cheap 80%: within
one file, `const API="https://api.x.com"` then `fetch(API+"/v1/users")` resolves with
no cross-file index at all. Cross-file resolution then only has to handle the imports
that survive bundling.

### 3.4 The Go-native options, ranked by how much they cost us

| option | AST? | Node needed? | cgo? | notes |
| --- | --- | --- | --- | --- |
| **jsluice** (`smacker/go-tree-sitter`) | yes, tree-sitter | no | **yes** | Already in the tree; the only thing that forces our `//go:build cgo` split |
| **gotreesitter** (m31labs) | yes, tree-sitter, 206 grammars, queries | no | **no** — "no CGo in the runtime" | Newer/less battle-tested; their own benchmark: 8,686,195 ns full parse of a 500-function file, 8 allocs ([gotreesitter](https://gotreesitter.m31labs.dev/)) |
| **tdewolff/parse/v2/js** | yes — `js.Parse` → `*js.AST`, `js.Walk` with `IVisitor` | no | **no** | Pure Go ECMAScript lexer **and** parser; the AST already models `ImportStmt`/`ExportStmt` with `Alias`, and a `Scope` type with `Declare`/`Use` — i.e. a scope model is built in ([pkg.go.dev](https://pkg.go.dev/github.com/tdewolff/parse/v2/js)) |
| **dop251/goja** | yes — `goja.Parse(name, src)` returns `*js_ast.Program` **without executing** | no | **no** | Also a full ES5.1+ interpreter if we ever want one; pure Go; has `Runtime.Interrupt` for timeouts ([pkg.go.dev](https://pkg.go.dev/github.com/dop251/goja)) |
| **robertkrimen/otto** | interpreter only | no | no | The engine goja was modelled on; goja is "6-7 times faster than otto on average" ([goja README](https://pkg.go.dev/github.com/dop251/goja)) |
| **evanw/esbuild** (`pkg/api`) | **no AST is exposed** | no | no | The Go API is `Build`/`Transform` → code, sourcemap, metafile; useful as a beautifier/normaliser and map producer, **not** a query surface ([pkg.go.dev](https://pkg.go.dev/github.com/evanw/esbuild/pkg/api)) |

**Recommendation.** If the cgo split is a real cost for us (it is: the `!cgo` build
ships a regex engine that upstream jsluice users call "degraded"), the cheapest
removal is *not* a new dependency but a **two-tier design**: keep jsluice where cgo is
available, and add a pure-Go *const-fold + matcher* pass using
`tdewolff/parse/v2/js` (which already carries a `Scope` model) for the `!cgo` build.
The same tier can absorb the export→import→use work in both builds.

---

## 4. Source maps and `sourcesContent`

### 4.1 What is in a `.map` file

Per the format as documented by the reference consumer
([mozilla/source-map](https://github.com/mozilla/source-map)):

| field | meaning |
| --- | --- |
| `version` | which source-map spec this map follows |
| `sources` | array of URLs to the original source files |
| `names` | array of identifiers referenced by individual mappings |
| `sourceRoot` | optional root the `sources` are relative to |
| `sourcesContent` | **optional** — array of the contents of the original source files |
| `mappings` | base64 VLQ string with the actual mappings |
| `file` | optional, the generated filename |
| `x_google_ignoreList` | optional, indices of third-party sources |

Two consequences matter to us:

* `sourcesContent` is **optional** — but when present it contains the original file
  contents, so "you could find the original code right in the source map"
  ([StackOverflow](https://stackoverflow.com/questions/32383865/how-to-use-sourcemaps-to-restore-the-original-file)).
* `mappings` is a **position** mapping (generated → original). It is not needed to
  recover the original source when `sourcesContent` is present; it is needed to say
  *which original file* a given byte of the bundle came from
  ([source-map-explorer](https://github.com/danvk/source-map-explorer)).

### 4.2 Does `sourcesContent` really contain the original source?

Yes, and it is treated as a finding in its own right. VulnRadar's dedicated check
"sourcemap-sourcescontent-exposed" states that "the `.map` file referenced by a
`//# sourceMappingURL` comment was fetched directly and its `sourcesContent` field is
present and non-empty, meaning the original, un-minified source files are embedded in
the map and are downloadable by anyone who requests the `.map` URL" — and calls it "a
stronger confirmation than the sourcemap-reference check, which only observes the
reference comment" ([VulnRadar](https://vulnradar.dev/checks/sourcemap-sourcescontent-exposed)).
A third-party write-up makes the same point from the other direction: "If
`sourcesContent` is present, reconstruction is nearly perfect. `sourcesContent` embeds
the full original source code directly in the map"
([xjavascript](https://www.xjavascript.com/blog/can-i-re-construct-the-original-javascript-source-file-from-a-minified-version-and-the-corresponding-source-map-file/)).

The practical consequence for a scanner: the minified bundle is where the credential
was *hidden*, and the source map is where it is *plain* — real variable names,
comments, and often the key next to its name.

### 4.3 What the best tools do with it

* `mozilla/source-map` — the reference consumer: `sourceContentFor(source)`,
  `hasContentsOfAllSources()`, `originalPositionFor(generatedPosition)`
  ([mozilla/source-map](https://github.com/mozilla/source-map)).
* `source-map-explorer` — attributes **every byte** of the minified bundle to the
  source file it came from and renders a treemap; `--json`/`--tsv` give the mapping
  table; it also distinguishes `[no source]` (code generated by a bundler) from
  `[unmapped]` (e.g. webpack keeps on-demand chunk content unmapped)
  ([source-map-explorer](https://github.com/danvk/source-map-explorer)).
* `bundle-wizard` — entry-point analysis built on top of source-map-explorer
  ([source-map-explorer tool list](https://github.com/danvk/source-map-explorer)).
* OWASP's WebAssembly chapter applies the same rule to `.wasm`: a `sourceMappingURL`
  custom section points at a map, and "if the map contains `sourcesContent`, or the
  referenced source files are downloadable, the original source code can be read"
  ([OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/)).

### 4.4 Our state, and the two gaps that remain

We already do the expensive part:

* `internal/crawl/extract_params.go:11-20` declares `SourceMapPayload` with **all six**
  fields — `Version`, `Sources`, `SourcesContent`, `Names`, `Mappings`, `File`,
  `SourceRoot`.
* `internal/crawl/extract_params.go:24-45` finds the map via the `SourceMap` header,
  the `X-SourceMap` header, the `//# sourceMappingURL=` comment, **or** the
  `<file>.js.map` convention.
* `internal/crawl/crawl.go:1134-1141` enqueues every entry of `sources` (skipping
  `webpack://`) as an `original-source` crawl target.
* `internal/crawl/crawl.go:1145-1149` scans each non-empty `sourcesContent` entry
  with `scanJS`.
* `internal/signals/signals.go:496` raises a signal when a `.map` body contains
  `sourcesContent`.

The gaps are narrow and cheap to close:

1. **`Names` and `Mappings` are parsed and never used.** `names` gives the original
   identifier behind a mangled binding — the difference between `a` and `apiKey`
   ([mozilla/source-map](https://github.com/mozilla/source-map)) — and `mappings`
   gives per-source byte attribution ([source-map-explorer](https://github.com/danvk/source-map-explorer)).
2. **Provenance is lost.** A secret found in `sourcesContent` is reported against the
   `.map` URL, because `crawl.go:1147` calls `scanJS(it.url, …)` with the *map's* URL.
   `sources[i]` is the file the content belongs to; carrying it would turn
   "app.js.map" into "src/services/billing.ts" — the difference between a finding a
   developer can act on and a blob.

---

## 5. Obfuscation: what is feasible **statically**

### 5.1 How modern obfuscators hide strings

`javascript-obfuscator` (the engine behind obfuscator.io) is a **source-to-source
transformer with published, documented behaviour** — "it is not encryption. Every
string the program uses is still present in the file, moved into an array and reached
through an index" ([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)).

Default output is three cooperating parts ([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)):

1. **the string array function** — returns an array of every string plus decoy
   counter strings, and reassigns itself;
2. **the accessor function** — `idx = idx - 0x17b; return array[idx]`;
3. **the rotation IIFE** — pushes/shifts the array in a `while` loop until a checksum
   expression equals a target number.

The options that change the work ([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript),
[obfuscator README](https://github.com/javascript-obfuscator/javascript-obfuscator)):

| option | default | effect on the work |
| --- | --- | --- |
| `stringArray` | true | strings moved into one array |
| `stringArrayRotate` | true | adds the checksum IIFE that restores order |
| `stringArrayShuffle` | true | randomises element order (rotation compensates) |
| `stringArrayIndexShift` | true | accessor subtracts a fixed offset |
| `stringArrayThreshold` | 0.75 | fraction of eligible strings moved |
| `stringArrayEncoding` | none | optional per-element `base64` or `rc4` |
| `stringArrayWrappersCount` | 1 | wrapper functions indirection the accessor |
| `identifierNamesGenerator` | hexadecimal | `_0x4a2b`-style names |
| `controlFlowFlattening` | false | rewrites control flow into dispatched blocks |
| `deadCodeInjection` | false | inserts unreachable decoy code |
| `selfDefending` | false | breaks the code if it is reformatted/beautified |
| `splitStrings` | false | splits literals into concatenated chunks |

Presets: **Default** and **Low** leave the array elements in plain text; **Medium**
adds base64 encoding + control-flow flattening + dead code; **High** adds RC4 + full
flattening ([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)).

The decode chain for the Default preset is mechanical
([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)): copy
the array → find the rotation target number → rotate → read the accessor's index
offset → substitute every accessor call.

**The trap to avoid:** "if you extract the array and resolve the accessor without
applying the rotation, you will get real strings from the array but at the wrong
indices … A URL can come out as an unrelated word from elsewhere in the table"
([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)).

### 5.2 What is feasible offline, without a browser

| obfuscation | offline? | what it takes | our recommendation |
| --- | --- | --- | --- |
| Default / Low preset string array | **yes** | array extraction + rotation + accessor | **implement** — this is the shape met most often |
| `stringArrayEncoding: base64` | **yes** | one extra base64 decode per element | implement with the above |
| `stringArrayEncoding: rc4` | **yes** | per-call key from the accessor's second argument; RC4 is 20 lines | implement if the shape is confirmed; report if not |
| `stringArrayWrappersCount > 1` | **yes** | peel wrapper functions | peel a bounded number of wrappers |
| `splitStrings` | **yes** | re-join adjacent literal concatenations | trivial with an AST |
| `controlFlowFlattening`, `deadCodeInjection` | partially | full deobfuscation is a program-analysis project | **do not** — detect and report, do not attempt |
| `selfDefending` | n/a | breaks beautifiers | no impact on a static reader |
| JSFuck (`[]()!+` alphabet) | in principle | the payload is a program in a six-character alphabet; decoding it is interpretation, not parsing | **do not** — detect and report; MITRE maps the obfuscation to T1027 and the reversal to T1140 ([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)) |

**The one step that wants an interpreter — and why we should not give it one.** The
rotation count is produced by a checksum expression evaluated over the array's own
literals (`parseInt(a(0x17c))/0x1 * (parseInt(a(0x18d))/0x2) + …`)
([decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript)). Two
options:

* **Evaluate it ourselves** — the expression is arithmetic over string literals
  produced by the accessor, i.e. `parseInt` of a string plus division and addition.
  A 60-line evaluator over the recovered array handles it with **no target code
  executed**.
* **Run it in a JS engine** — `goja` can do it in five lines
  ([pkg.go.dev](https://pkg.go.dev/github.com/dop251/goja)), but that means executing
  attacker-controlled code inside our scanner's process. §8 is about why we should not.
  Note the precedent: the nuclei JavaScript protocol hit exactly this class of bug —
  CVE-2026-76819, an out-of-bounds heap write in goja giving "arbitrary native code
  execution on the scanner host when running untrusted JavaScript templates"
  ([advisory](https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76819/)).

**Net:** obfuscated bundles are common enough to matter, and the Default preset is
fully readable statically. A detector that says *"this file is obfuscator.io output;
here is the recovered string table; here are the URLs and keys inside it"* is a large
win for a small amount of deterministic code — and it needs no browser and no
interpreter.

---

## 6. WebAssembly in bundles

**Can a credential be inside a `.wasm`?** Yes. OWASP's WebAssembly reconnaissance
chapter is explicit that Wasm modules "often contain hardcoded infrastructure
details", listing backend API base URLs and paths, WebSocket endpoints, staging and
internal hostnames, private IP addresses with ports, and third-party service URLs —
and that extracting this "can reveal endpoints that are not referenced anywhere in the
visible JavaScript" ([OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/)). A vendor write-up covers the same ground under the title "Extracting Secrets" from a Wasm binary
([jsmon](https://blogs.jsmon.sh/webassembly-binary-reverse-engineering-decompiling-wasm-extracting-secrets-and-exploiting-linear-memory/)).

**The practical scan** ([OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/)):

1. **Find the module.** Do not trust the extension or the MIME type: modules may be
   served as `.bin`, `.dat`, or with no extension, or compressed as `.wasm.gz` /
   `.wasm.br`. The 8-byte header `\0asm\x01\x00\x00\x00` is the real test — in
   JavaScript the same header appears as the base64 prefix `AGFzbQ`.
2. **Locate it from the JS.** Search the bundle for `WebAssembly.instantiate`,
   `instantiateStreaming`, `compile`, `compileStreaming`, `new WebAssembly.Module`,
   `new WebAssembly.Instance` — this is more reliable than the network log, because
   modules are often fetched, decompressed in JS and instantiated from an
   `ArrayBuffer`.
3. **Extract strings.** "String literals are stored in the module's data segments, so
   they can be searched directly in the binary" — `strings -n 6 module.wasm | grep -Eio
   '(https?|wss?|ftp)://[^[:space:]"'\'']+'`, plus a private-IP grep and a UTF-16
   variant (`strings -n 6 -el`) for .NET toolchains.
4. **Optional, richer.** `wasm-objdump -h` lists sections; the `name` custom section
   gives original function and variable names ("Recovered names such as
   `check_license_key` or `encrypt_password` provide immediate targets for further
   analysis"); `producers` names the toolchain; `sourceMappingURL` points at a Wasm
   source map that may itself carry `sourcesContent`.
5. **Honest limits.** Custom sections can be stripped ("A module with no custom
   sections at all is common in production builds"); strings that are compressed,
   encrypted or assembled at runtime will not appear in the string scan; and OWASP
   deliberately places *actual credential extraction* outside the reconnaissance
   phase.

**Our state:** `internal/evidence/wayback.go:22` lists `wasm` among the archived
static extensions, but `internal/crawl/crawl.go` has no `.wasm` branch — a fetched
`.wasm` body is treated as a non-text asset and never parsed. A ~50-line module
scanner (magic bytes → string pass → URL/IP regexes) is the cheapest unclaimed win in
this document.

---

## 7. Service workers and web workers

### 7.1 What they hide

A **service worker** is registered from page JavaScript —
`navigator.serviceWorker.register('/sw.js')` — so it is not linked from the HTML and
a link-following crawler never reaches it ([MDN ServiceWorker](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorker)).
Inside it, the `fetch` event handler commonly holds the API base URL, cache names, and
**hardcoded request headers** (`Authorization`, `X-Api-Key`), because the worker is the
thing that talks to the backend on the page's behalf.

A **web worker** holds API logic off the main thread: `new Worker('/static/w.worker.js')`
or `new Worker(new URL('./w.js', import.meta.url))`. Blob workers
(`URL.createObjectURL(new Blob([...]))`) keep their code inside the main bundle — so
the code is still visible to a static analyser, but the *worker boundary* hides the
API contract from anything that only looks at the main entry point.

OWASP's WebAssembly chapter makes the same point for the platform at large: "Check Web
Workers and Service Workers as well. They are common places where Wasm is loaded, and
their traffic may appear under separate targets in the DevTools"
([OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/)).

### 7.2 How crawlers find them today

Overwhelmingly **at runtime**: DevTools shows service-worker and worker traffic under
separate targets ([OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/)), and a browser-driven crawler sees the registration because the page executes it.

Statically, the registration call site is right there in the JavaScript — and that is
precisely the case where an AST query beats a regex:

* `navigator.serviceWorker.register("/sw.js")` → the literal is a **fetch target**;
  our crawler should enqueue it with the same scope/host/robots checks it applies to
  any other URL (`internal/crawl/crawl.go:1137` already has `sameHost` +
  `allowedByRobots` to copy).
* `new Worker("/static/w.js")` → same, plus a hint that the file is worth a
  *priority* pass, because worker code is where API logic usually lives.

**This is a genuinely cheap win for us**: one tree-sitter query over the bundle
(`(call_expression function: (member_expression property: (property_identifier) @prop) arguments: (arguments (string) @arg))`
filtered on `prop ∈ {register, Worker}`) turns the registration into a crawl target,
and the fetched script then goes through the *existing* `scanJS` pipeline for routes,
params and secrets. The one risk is SSRF-shaped — the target names a URL we will
fetch — which is why the scope checks must be reused verbatim, not re-invented.

---

## 8. Framework fingerprints that reveal architecture

| framework | fingerprint | what it buys | citation |
| --- | --- | --- | --- |
| **Next.js** (pages) | `/_next/static/<buildId>/_buildManifest.js`; the manifest maps **every route** to its chunk | The complete route list of the app, including routes the crawler never loaded — "NextJS will only load JS files that are needed in that page, making it so some funcionality becomes hidden from devTools" | [thankunext](https://github.com/c3l3si4n/thankunext), [what `_buildManifest.js` does](https://stackoverflow.com/questions/63510179/what-does-buildmanifest-js-in-nextjs-do-and-can-it-be-disabled) |
| **Next.js** (data routes) | `buildId` from `__NEXT_DATA__` → `/_next/data/<buildId>/…json` | JSON payloads for pages whose HTML never mentions the API | [Ozone-NextJS-Scanner](https://github.com/zoro-v/Ozone-NextJS-Scanner) |
| **Next.js** (app router) | route handlers and dynamic metadata routes are `ƒ` entries in the build output | tells you which `/api/...` paths are real handlers | [Next.js build guide](https://nextjs.org/docs/app/guides/building) |
| **Nuxt** | assets under `/_nuxt/`; the SSR payload is `window.__NUXT__` | the payload names the route and the data the server already loaded | [Nuxt payload](https://jsschools.com/nuxt/payload/), [Nuxt security testing](https://ironimo.online/blog/nuxtjs-security-testing-nuxt-public-env-exposure-nitro-server-routes-ssr-state-pollution) |
| **Angular CLI** | `main.<hash>.js`, `polyfills.<hash>.js`, `runtime.<hash>.js`, `chunk-*.js` | "Angular CLI generates bundles in dist: main, polyfills, runtime, and chunk files" — lazy chunks are where the API calls live | [ByteHide Angular obfuscator](https://bytehide.com/platform/shield/obfuscation/javascript/angular) |
| **SvelteKit** | `.svelte-kit/output/client/_app/chunks/*.js` and `_app/assets/*` | the client route manifest and its chunk list | [sveltejs/kit#4379 build log](https://github.com/sveltejs/kit/issues/4379) |
| **Vite** | `/assets/<name>-<hash>.js` | dynamic-import targets (we already extract these at `internal/crawl/extract_params.go:643`) | [source-map-explorer on bundler-generated code](https://github.com/danvk/source-map-explorer) |

**Why this is worth building.** A framework fingerprint converts guessing into
lookup: one boolean ("this is Next.js") tells you the exact path of the route
manifest (`/_next/static/<buildId>/_buildManifest.js`), the exact prefix of the static
tree (`/_next/`, `/_nuxt/`, `/_app/`), and which SSR payload to parse. We already do
the Next.js half (`internal/crawl/nextjs.go:12` lists `_buildManifest`, `_ssgManifest`,
`static/chunks/pages/`; `nextjs.go:116-117` extracts `__NEXT_DATA__` and
`window.__NUXT__`); the Nuxt, Angular and SvelteKit halves are missing, and each is a
constant plus a path template.

**A caveat on the fingerprinting tools**: Wappalyzer and Retire.js are the two
household names, and Retire.js is the one that matters for *security* (it maps
detected library versions to CVEs and can emit an SBOM
([retire.js](https://github.com/RetireJS/retire.js)). Retire.js is a Node tool, but
its signature database is plain JSON of JS-level regexes — portable to Go. The
framework table above needs no tool at all.

---

## 9. The "static analysis is not enough" argument — and the safety of executing target JS

### 9.1 What runtime genuinely buys

* **Resolved values.** jsluice's authors are explicit: "If we were doing dynamic
  analysis with a real JavaScript engine we could get the value of the `method`
  variable, but only if the function was executed"
  ([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)).
  Every `EXPR` we collapse is a value only the running program knows.
* **DOM sinks and their taint sources.** Burp's DOM Invader instruments the page's
  sources and sinks at runtime, injects a canary and reports which sinks are
  controllable — it is a browser tool by design, available only inside Burp's own
  Chromium ([DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader),
  [DOM XSS testing](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/dom-xss)).
* **Post-render traffic.** katana's own documentation states the limit of its standard
  mode: it "analyzes HTTP responses body as is, without any javascript or DOM
  rendering, potentially missing post-dom-rendered endpoints or asynchronous endpoint
  calls", and only the headless mode covers that
  ([katana](https://github.com/projectdiscovery/katana)).
* **Interaction-dependent behaviour.** The strongest academic statement is from
  NDSS 2026: prior work on automated DOM-XSS detection "does not interact with the
  page and thus misses vulnerabilities in event handlers whose execution depends on
  user actions", and their fuzzer "finds 15% more vulnerabilities" than prior work
  ([SWIPE, NDSS 2026](https://www.ndss-symposium.org/ndss-paper/dom-xss-detection-via-webpage-interaction-fuzzing-and-url-component-synthesis/)).

So the "static is not enough" argument is **correct — for DOM-XSS and taint analysis**.
It is much weaker for our actual job (endpoint and secret discovery), because the
things runtime reveals are (a) values we can partly recover from source maps and
binding, and (b) behaviours that are not about *finding* endpoints at all.

### 9.2 What runtime costs

1. **A browser per target.** katana ships its own Chrome, needs `--no-sandbox` when
   run as root, and supports attaching to an operator-launched browser over the
   DevTools websocket (`-cwu ws://127.0.0.1:9222/...`)
   ([katana](https://github.com/projectdiscovery/katana)) — memory, disk, and a
   patching obligation: "renderer RCE plus a sandbox-escape chain is a recurring class
   of in-the-wild exploit, which is exactly why browsers ship security patches on a
   near-weekly cadence" ([PandaStack](https://www.pandastack.ai/blog/browser-isolation-microvm/)).
2. **Network egress from the browser.** The target's JS can make the browser contact
   third parties. A scanner that is "offline" would break that promise; the standard
   mitigation is remote browser isolation, where "all untrusted web code" runs at the
   edge and only pixels/DOM are streamed back ([Cloudflare RBI](https://www.cloudflare.com/sase/products/browser-isolation/),
   [RBI overview](https://cloudsecop.net/en/blog/browser-isolation-deep-dive/)) — which
   is infrastructure we do not have and would not want for a bulk crawler.
3. **The "headless DOM" is not a browser.** Running untrusted pages in a Node DOM
   implementation is not safer: happy-dom "is vulnerable to remote code execution when
   used for rendering untrusted web pages", because "malicious JavaScript code can
   bypass the insufficient isolation deployed by happy-dom to escape" its sandbox
   ([CVE-2025-61927 analysis](https://www.endorlabs.com/learn/happier-doms-the-perils-of-running-untrusted-javascript-code-outside-of-a-web-browser)).
4. **Even in-process JS engines are RCE surface.** Nuclei's `javascript:` protocol
   executes operator-supplied templates with goja; an out-of-bounds heap write there
   gave "arbitrary native code execution on the scanner host when running untrusted
   JavaScript templates", and the fix was v3.10.0 plus, in v3.11.0, requiring
   cryptographic signatures for JavaScript templates
   ([CVE-2026-76819](https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76819/)).
   The advisory's own workaround reads: "do not run untrusted JavaScript templates".

### 9.3 What the established tools actually do

| tool | does it execute target JS? | detail |
| --- | --- | --- |
| **nuclei** | **no** — it executes *templates*, not the scanned site's JS | the `javascript:` protocol runs operator-supplied code; after CVE-2026-76819 it requires signed templates ([CVE-2026-76819](https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76819/)); the `headless` protocol is a separate, explicit choice ([nuclei headless protocol](https://docs.projectdiscovery.io/templates/protocols/headless)) |
| **katana** | **opt-in only** — headless is off by default and labelled experimental; `-xhr` extraction exists only in headless mode | standard mode is "much faster as it doesn't have the browser overhead" and misses post-render endpoints ([katana](https://github.com/projectdiscovery/katana)) |
| **Burp DOM Invader** | **yes, in a browser** — but the browser is the operator's, and the tool is human-in-the-loop | "available exclusively via Burp's built-in browser, where it comes preinstalled as an extension" ([DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)) |
| **jsluice** | **no** — by design | "Rather than using regular expressions alone, `jsluice` uses `go-tree-sitter`" ([jsluice README](https://github.com/BishopFox/jsluice)) |

The pattern is consistent: **runtime is opt-in, isolated and supervised.** Nobody
ships "execute every target's JS by default" in a bulk scanner — and the two public
incidents above (happy-dom, nuclei/goja) are exactly what that pattern is protecting
against.

### 9.4 Our honest verdict

**Executing untrusted JavaScript from a scanned target is not acceptable for this
scanner, in-process, at scale.** We are a bulk crawler holding credentials in memory
across many hosts; a code-execution primitive in that process is catastrophic, and the
precedent shows the risk is real (happy-dom CVE-2025-61927; nuclei CVE-2026-76819).
Static analysis is also simply the cheaper half of the trade: the browser path costs
a process per target, egress we cannot promise to control, and a weekly patching
obligation, in exchange for values we can recover statically in the two cases that
matter (source maps and bindings).

**What we should do instead, in order:**

1. **Get the runtime's value statically where it exists.** Source maps are the
   runtime's own record of the program (we already read them — §4.4), and binding
   resolves the constants that `EXPR` stands for (§3).
2. **Keep the deobfuscation step out of any interpreter.** The rotation checksum is
   arithmetic over the string array; evaluate it ourselves rather than running target
   code (§5.2).
3. **If a runtime mode is ever added**, it must be: opt-in per run; a separate OS
   process or container with **no scanner credentials**; egress-restricted to the
   target host; hard memory and wall-clock limits; and never in the scanner's own
   process. The cheapest safe shape is the one katana already supports — attach to a
   browser the *operator* launched over the DevTools websocket
   (`-cwu`, [katana](https://github.com/projectdiscovery/katana)) — because the
   untrusted-code blast radius then stops at the operator's browser.
4. **Do not pretend to cover DOM-XSS.** If we ever want DOM-XSS triage, that is a
   browser product (like DOM Invader), not a crawler feature; claiming otherwise
   would be dishonest about what our findings mean.

---

## 10. The six techniques with the best yield-per-cost

Ranked for a **static, offline, Go-native** scanner, with the tie-in to our tree:

1. **Finish the source-map story (per-source provenance + `names`).** We already
   parse `sourcesContent`; adding `sources[i]` to each finding and using `names` to
   recover original identifiers turns a map-shaped finding into a
   developer-actionable one. Cost: ~100 lines; no new dependency.
   ([mozilla/source-map](https://github.com/mozilla/source-map),
   [source-map-explorer](https://github.com/danvk/source-map-explorer))
2. **Follow `serviceWorker.register(...)` and `new Worker(...)` as crawl targets.**
   One AST query converts a hidden script into a scanned script; the fetched file then
   reuses the whole existing pipeline. Cost: one query plus the scope checks we
   already have (`internal/crawl/crawl.go:1137`).
   ([MDN ServiceWorker](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorker),
   [OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/))
3. **Const-fold `BASE + "/path"` inside a bundle, and resolve imports across files.**
   This is what turns two literals into one route, and it is the cheapest half of
   export→import→use; the AST already exists (jsluice `Query`), and a pure-Go
   fallback exists via `tdewolff/parse/v2/js`'s `Scope`.
   ([pkg.go.dev jsluice](https://pkg.go.dev/github.com/BishopFox/jsluice),
   [tdewolff/parse/v2/js](https://pkg.go.dev/github.com/tdewolff/parse/v2/js),
   [webpack scope hoisting](https://webpack.js.org/plugins/module-concatenation-plugin/))
4. **Keep `EXPR` shapes as route templates instead of discarding them.**
   `/api/v1/EXPR/orders` → `/api/v1/{}/orders` is a fuzzing target we are currently
   throwing away at `internal/crawl/jsroutes.go:126`. Cost: one branch.
   ([pkg.go.dev](https://pkg.go.dev/github.com/BishopFox/jsluice))
5. **Scan `.wasm` bodies (magic bytes → string pass → URL/host/IP regexes).** A
   category of hardcoded infrastructure that no JS regex can ever see, and we already
   fetch `.wasm` for the archive.
   ([OWASP WSTG](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/),
   [WASM-Hunter](https://github.com/Galaxy-sc/WASM-Hunter))
6. **Fingerprint the framework and fetch the route manifest.** One boolean per bundle
   buys the exact path of `_buildManifest.js` / `/_nuxt/` / `main.<hash>.js`, which
   turns route discovery from "guess paths" into "read the list".
   ([thankunext](https://github.com/c3l3si4n/thankunext),
   [Angular CLI bundles](https://bytehide.com/platform/shield/obfuscation/javascript/angular))

*Below this line: what we recommend **not** building — a runtime/headless mode (§9.4),
control-flow-flattening deobfuscation (§5.2), and JSFuck decoding (§5.2).*

---

## Sources

- [jsluice — Go package documentation](https://pkg.go.dev/github.com/BishopFox/jsluice) · [repository](https://github.com/BishopFox/jsluice) · [Bishop Fox deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive) · [`url-matchers.go`](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/url-matchers.go) · [`secret-matchers.go`](https://raw.githubusercontent.com/BishopFox/jsluice/0ddfab153e06/secret-matchers.go) · [`jsurls-sinks`](https://pkg.go.dev/github.com/BishopFox/jsluice/cmd/jsurls-sinks)
- [smacker/go-tree-sitter](https://github.com/smacker/go-tree-sitter) · [gotreesitter (pure Go, no CGo)](https://gotreesitter.m31labs.dev/) · [tdewolff/parse/v2/js](https://pkg.go.dev/github.com/tdewolff/parse/v2/js) · [dop251/goja](https://pkg.go.dev/github.com/dop251/goja) · [evanw/esbuild pkg/api](https://pkg.go.dev/github.com/evanw/esbuild/pkg/api) · [tree-sitter query syntax](https://tree-sitter.github.io/tree-sitter/using-parsers#pattern-matching-with-queries) · [tree-sitter-javascript node types](https://github.com/tree-sitter/tree-sitter-javascript/blob/master/src/node-types.json)
- [projectdiscovery/katana](https://github.com/projectdiscovery/katana) · [nuclei headless protocol](https://docs.projectdiscovery.io/templates/protocols/headless) · [nuclei CVE-2026-76819 advisory](https://advisories.gitlab.com/golang/github.com/projectdiscovery/nuclei/v3/CVE-2026-76819/) · [nuclei GHSA-vxg7-f2jj-jmqm](https://github.com/projectdiscovery/nuclei/security/advisories/GHSA-vxg7-f2jj-jmqm)
- [PortSwigger DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader) · [DOM XSS with DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/dom-xss) · [HackTricks DOM Invader](https://hacktricks.wiki/en/pentesting-web/xss-cross-site-scripting/dom-invader.html)
- [mozilla/source-map](https://github.com/mozilla/source-map) · [source-map-explorer](https://github.com/danvk/source-map-explorer) · [VulnRadar sourcemap-sourcescontent-exposed](https://vulnradar.dev/checks/sourcemap-sourcescontent-exposed) · [sourcemaps and the original file (StackOverflow)](https://stackoverflow.com/questions/32383865/how-to-use-sourcemaps-to-restore-the-original-file) · [reconstruction with sourcesContent](https://www.xjavascript.com/blog/can-i-re-construct-the-original-javascript-source-file-from-a-minified-version-and-the-corresponding-source-map-file/)
- [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator) · [obfuscator.io decode guide](https://klaroskope.com/learn/decode-obfuscator-io-javascript) · [What is JSFuck](https://klaroskope.com/learn/what-is-jsfuck) · [Why JSFuck decoders produce wrong output](https://klaroskope.com/learn/why-jsfuck-deobfuscation-breaks)
- [OWASP WSTG — WebAssembly Reconnaissance](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/) · [WASM-Hunter](https://github.com/Galaxy-sc/WASM-Hunter) · [jsmon — WebAssembly binary reverse engineering](https://blogs.jsmon.sh/webassembly-binary-reverse-engineering-decompiling-wasm-extracting-secrets-and-exploiting-linear-memory/)
- [MDN ServiceWorker](https://developer.mozilla.org/en-US/docs/Web/API/ServiceWorker) · [web.dev service workers](https://web.dev/articles/codelab-service-workers)
- [thankunext](https://github.com/c3l3si4n/thankunext) · [what `_buildManifest.js` does](https://stackoverflow.com/questions/63510179/what-does-buildmanifest-js-in-nextjs-do-and-can-it-be-disabled) · [Ozone-NextJS-Scanner](https://github.com/zoro-v/Ozone-NextJS-Scanner) · [Next.js build output](https://nextjs.org/docs/app/guides/building) · [Nuxt payload](https://jsschools.com/nuxt/payload/) · [Nuxt security testing](https://ironimo.online/blog/nuxtjs-security-testing-nuxt-public-env-exposure-nitro-server-routes-ssr-state-pollution) · [Angular CLI bundle layout](https://bytehide.com/platform/shield/obfuscation/javascript/angular) · [SvelteKit build output](https://github.com/sveltejs/kit/issues/4379)
- [GerbenJavado/LinkFinder](https://github.com/GerbenJavado/LinkFinder) · [m4ll0k/SecretFinder](https://github.com/m4ll0k/SecretFinder) · [devanshbatham/ParamSpider](https://github.com/devanshbatham/ParamSpider) · [Retire.js](https://github.com/RetireJS/retire.js) · [SonarJS rules](https://github.com/SonarSource/SonarJS/tree/master/packages/analysis/src/jsts/rules) · [Semgrep taint mode](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [webpack ModuleConcatenationPlugin](https://webpack.js.org/plugins/module-concatenation-plugin/) · [Apollo GraphQL request format](https://www.apollographql.com/docs/apollo-server/workflow/requests)
- [SWIPE — DOM-XSS Detection via Webpage Interaction Fuzzing (NDSS 2026)](https://www.ndss-symposium.org/ndss-paper/dom-xss-detection-via-webpage-interaction-fuzzing-and-url-component-synthesis/) · [XSSGuard (DOM-based XSS is injected by client-side JS, never in the response body)](https://journals.sagepub.com/doi/10.3233/FAIA260652)
- [happy-dom CVE-2025-61927 analysis](https://www.endorlabs.com/learn/happier-doms-the-perils-of-running-untrusted-javascript-code-outside-of-a-web-browser) · [Browser isolation in microVMs](https://www.pandastack.ai/blog/browser-isolation-microvm/) · [Cloudflare Browser Isolation](https://www.cloudflare.com/sase/products/browser-isolation/) · [RBI deep dive](https://cloudsecop.net/en/blog/browser-isolation-deep-dive/)
