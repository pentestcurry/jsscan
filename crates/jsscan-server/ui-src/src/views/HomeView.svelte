<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { api } from '../lib/api';
  import type { ToolInfo, ToolsResponse } from '../lib/catalog';
  import { countUpStats } from '../lib/dashboard';
  import { isTerminal, looksLikeSubdomain, parseJsonArray, parseJsonObject, splitCsv } from '../lib/format';
  import { showToast } from '../lib/toast';
  import type { ScanSummary } from '../lib/types';

  interface ScanCreateResponse {
    id: string;
    [key: string]: unknown;
  }

  let domain = $state('');
  let policyUrl = $state('');
  let live = $state(true);
  let autoCrawl = $state(true);
  let brute = $state(false);
  // Coverage defaults, measured on upstox.com (2026-12-06): a default scan
  // reached only 42 of 118 alive hosts and verified 0 of 165 secrets. These
  // stay one uncheck/toggle away, but the default run should be the full one.
  let unlimited = $state(true);
  let ignoreRobots = $state(false);
  let fetchExternalScripts = $state(true);
  let archivedBundles = $state(true);
  let authDiff = $state(false);
  let verifySecrets = $state(true);
  let collectEvidence = $state(true);
  let confirmSignals = $state(false);
  // Nuclei parked for now: with unlimited on, its pass ballooned to 1,166
  // targets with no timeout and froze a scan for ~25 minutes. Off until the
  // stage gets a sane budget back.
  let runNuclei = $state(false);
  let allowedExternalHosts = $state('');
  let scheduleIntervalMin = $state('');
  let webhookUrl = $state('');
  let dnsResolvers = $state('');
  let probePorts = $state('');
  let deep = $state(false);
  let stallPages = $state('50');

  let secondaryBearer = $state('');
  let secondaryCookies = $state('');
  let secondaryHeaders = $state('');

  let authCookies = $state('');
  let authHeaders = $state('');
  let authFormUrl = $state('');
  let authFormUsername = $state('');
  let authFormPassword = $state('');
  let authFormContentType = $state('form');
  let authFormUsernameField = $state('username');
  let authFormPasswordField = $state('password');
  let authFormCsrfToken = $state('');
  let authFormCsrfField = $state('');
  let authFormFollowRedirects = $state(true);
  let authFormPreLoginUrl = $state('');
  let authFormCsrfSelector = $state('');
  let authFormTokenJsonPath = $state('');

  let authRefreshUrl = $state('');
  let authRefreshToken = $state('');
  let authClientId = $state('');
  let authClientSecret = $state('');
  let authAccessTokenField = $state('access_token');
  let authRefreshInterval = $state('900');

  let nucleiSeverities = $state('');
  let nucleiTags = $state('');
  let nucleiExcludeTags = $state('');
  let nucleiConcurrency = $state('');
  let nucleiRateLimit = $state('');
  let nucleiTimeout = $state('');
  let nucleiRetries = $state('');
  let nucleiTemplatesDir = $state('');
  let nucleiProxyUrl = $state('');

  let stats: ScanSummary[] | null = $state(null);
  let toolsPayload: ToolsResponse | ToolInfo[] | null = $state(null);
  let sourcesCatalog: string[] | null = $state(null);
  let toolsCatalog: string[] | null = $state(null);
  let starting = $state(false);
  let statsStrip: HTMLElement | undefined = $state(undefined);

  const registry = $derived.by<ToolInfo[]>(() => {
    const payload = toolsPayload;
    return Array.isArray(payload) ? payload : (payload?.registry ?? []);
  });
  const kaliTools = $derived.by<ToolInfo[]>(() => {
    const payload = toolsPayload;
    return Array.isArray(payload) ? [] : (payload?.kali ?? []);
  });
  const nucleiTool = $derived.by<ToolInfo | null>(() => {
    const payload = toolsPayload;
    return Array.isArray(payload) ? null : (payload?.nuclei ?? null);
  });
  const showToolsPanel = $derived(toolsPayload !== null);
  const subdomainDetected = $derived(looksLikeSubdomain(domain));

  const initialStats = $derived.by(() => {
    if (!stats) return null;
    return {
      total: stats.length,
      running: stats.filter((scan) => !isTerminal(scan.status)).length,
      names: stats.reduce((sum, scan) => sum + (Number(scan.name_count) || 0), 0),
      alive: stats.reduce((sum, scan) => sum + (Number(scan.alive_count) || 0), 0),
    };
  });

  function catalogNames(list: unknown[] | undefined): string[] {
    return (list ?? [])
      .map((entry) => {
        if (typeof entry === 'string') return entry;
        if (entry && typeof entry === 'object' && 'name' in entry) {
          const name = (entry as { name?: unknown }).name;
          return typeof name === 'string' ? name : '';
        }
        return '';
      })
      .filter(Boolean);
  }

  function availableNames(list: ToolInfo[] | undefined): string[] {
    return (list ?? []).filter((entry) => entry.available).map((entry) => entry.name).filter(Boolean);
  }

  async function loadCatalog(): Promise<void> {
    try {
      const payload = await api<ToolsResponse | ToolInfo[]>('/api/tools');
      toolsPayload = payload;
      const passive = Array.isArray(payload) ? [] : (payload.passive ?? []);
      const registryTools = Array.isArray(payload) ? payload : (payload.registry ?? []);
      const kali = Array.isArray(payload) ? [] : (payload.kali ?? []);
      sourcesCatalog = catalogNames(passive as unknown[]);
      toolsCatalog = [...availableNames(registryTools), ...availableNames(kali)];
    } catch {
      sourcesCatalog = sourcesCatalog ?? [];
      toolsCatalog = toolsCatalog ?? [];
    }
  }

  async function loadStats(): Promise<void> {
    try {
      const list = await api<ScanSummary[]>('/api/scans');
      stats = Array.isArray(list) ? list : [];
      await tick();
      countUpStats(statsStrip);
    } catch {
      stats = null;
    }
  }

  onMount(() => {
    void loadCatalog();
    void loadStats();
  });

  function parsePositiveInt(value: string): number {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  }

  async function onStart(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (starting) return;

    const cleanDomain = domain.trim();
    if (!cleanDomain) return;

    if (sourcesCatalog === null || toolsCatalog === null) await loadCatalog();

    let cookies: unknown;
    let headers: unknown;
    if (authCookies.trim()) {
      cookies = parseJsonArray(authCookies.trim()) ?? parseJsonObject(authCookies.trim());
      if (cookies === null || cookies === undefined) {
        showToast('Invalid cookies JSON', 'error');
        return;
      }
    }
    if (authHeaders.trim()) {
      headers = parseJsonObject(authHeaders.trim());
      if (headers === null) {
        showToast('Invalid headers JSON', 'error');
        return;
      }
    }

    const body: Record<string, unknown> = {
      domain: cleanDomain,
      policy_url: policyUrl.trim(),
      live,
      auto_crawl: autoCrawl,
      brute,
      unlimited,
      ignore_robots: ignoreRobots,
      fetch_external_scripts: fetchExternalScripts,
      archived_bundles: archivedBundles,
      auth_diff: authDiff,
      verify_secrets: verifySecrets,
      collect_evidence: collectEvidence,
      confirm_signals: confirmSignals,
      allowed_external_hosts: splitCsv(allowedExternalHosts),
      schedule_interval_min: parsePositiveInt(scheduleIntervalMin),
      webhook_url: webhookUrl.trim(),
      dns_resolvers: splitCsv(dnsResolvers),
      probe_ports: splitCsv(probePorts).map(Number).filter((n) => n > 0),
      deep,
      sources: sourcesCatalog ?? [],
      tools: toolsCatalog ?? [],
      skip_nuclei: !runNuclei,
      stall_pages: parsePositiveInt(stallPages) || 50,
    };

    const authConfig: Record<string, unknown> = {};
    if (cookies !== undefined) authConfig.cookies = cookies;
    if (headers !== undefined) authConfig.headers = headers;

    if (authFormUrl.trim() && authFormUsername.trim() && authFormPassword) {
      authConfig.form_login = {
        url: authFormUrl.trim(),
        username: authFormUsername.trim(),
        password: authFormPassword,
        username_field: authFormUsernameField.trim() || 'username',
        password_field: authFormPasswordField.trim() || 'password',
        csrf_token: authFormCsrfToken.trim(),
        csrf_field: authFormCsrfField.trim(),
        follow_redirects: authFormFollowRedirects,
        content_type: authFormContentType,
        pre_login_url: authFormPreLoginUrl.trim(),
        csrf_selector: authFormCsrfSelector.trim(),
        token_json_path: authFormTokenJsonPath.trim(),
      };
    }

    if (authRefreshUrl.trim() && authRefreshToken.trim()) {
      authConfig.token_refresh = {
        url: authRefreshUrl.trim(),
        refresh_token: authRefreshToken.trim(),
        client_id: authClientId.trim(),
        client_secret: authClientSecret.trim(),
        access_token_field: authAccessTokenField.trim() || 'access_token',
        interval: (parsePositiveInt(authRefreshInterval) || 900) * 1000,
      };
    }

    if (Object.keys(authConfig).length) body.auth_config = authConfig;

    if (authDiff) {
      const secondary: Record<string, unknown> = {};
      if (secondaryCookies.trim()) {
        const parsed = parseJsonArray(secondaryCookies.trim()) ?? parseJsonObject(secondaryCookies.trim());
        if (parsed === null) {
          showToast('Invalid secondary cookies JSON', 'error');
          return;
        }
        secondary.cookies = parsed;
      }
      if (secondaryHeaders.trim()) {
        const parsed = parseJsonObject(secondaryHeaders.trim());
        if (parsed === null) {
          showToast('Invalid secondary headers JSON', 'error');
          return;
        }
        secondary.headers = parsed;
      }
      if (secondaryBearer.trim()) secondary.bearer_token = secondaryBearer.trim();
      if (Object.keys(secondary).length) body.secondary_auth = secondary;
    }

    const nuclei: Record<string, unknown> = {};
    const severities = splitCsv(nucleiSeverities);
    const tags = splitCsv(nucleiTags);
    const excludeTags = splitCsv(nucleiExcludeTags);
    if (severities.length) nuclei.severities = severities;
    if (tags.length) nuclei.tags = tags;
    if (excludeTags.length) nuclei.exclude_tags = excludeTags;
    const concurrency = parsePositiveInt(nucleiConcurrency);
    const rateLimit = parsePositiveInt(nucleiRateLimit);
    const timeout = parsePositiveInt(nucleiTimeout);
    if (concurrency) nuclei.concurrency = concurrency;
    if (rateLimit) nuclei.rate_limit = rateLimit;
    if (timeout) nuclei.timeout = timeout;
    if (nucleiRetries.trim() !== '') {
      const parsed = Number.parseInt(nucleiRetries, 10);
      if (Number.isFinite(parsed) && parsed >= 0) nuclei.retries = parsed;
    }
    if (nucleiTemplatesDir.trim()) nuclei.templates_dir = nucleiTemplatesDir.trim();
    if (nucleiProxyUrl.trim()) nuclei.proxy_url = nucleiProxyUrl.trim();
    if (Object.keys(nuclei).length) body.nuclei = nuclei;

    starting = true;
    try {
      const res = await api<ScanCreateResponse>('/api/scans', {
        method: 'POST',
        body,
        headers: { 'X-JSSCAN-Auto-Policy': '1' },
      });
      window.location.hash = `#/scan/${res.id}`;
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      starting = false;
    }
  }

  function toolRow(tool: ToolInfo) {
    return {
      name: tool.name,
      available: Boolean(tool.available),
      path: tool.path ?? '',
      version: tool.version ?? '',
      foundElsewhere: tool.found_elsewhere ?? '',
    };
  }
</script>

{#snippet toolLine(tool: ToolInfo)}
  {@const row = toolRow(tool)}
  <div>
    <strong>{row.name}</strong> —
    {#if row.available}
      <span class="ok">ok</span> {row.path}
    {:else}
      <span class="err">missing</span>
    {/if}
    {#if row.version}<div class="muted">{row.version}</div>{/if}
    {#if row.foundElsewhere}<div class="muted">{row.foundElsewhere}</div>{/if}
  </div>
{/snippet}

<div class="stats" id="stats-strip" bind:this={statsStrip}>
  {#if initialStats}
    <div class="stat-card"><div class="stat-num" data-count={initialStats.total}>0</div><div class="stat-label">scans</div></div>
    <div class="stat-card"><div class="stat-num{initialStats.running ? ' run' : ''}" data-count={initialStats.running}>0</div><div class="stat-label">running</div></div>
    <div class="stat-card"><div class="stat-num" data-count={initialStats.names}>0</div><div class="stat-label">names found</div></div>
    <div class="stat-card"><div class="stat-num" data-count={initialStats.alive}>0</div><div class="stat-label">alive hosts</div></div>
  {:else}
    <span class="muted">Loading…</span>
  {/if}
</div>

<section class="hero">
  <h1>JS Scanner</h1>
  <p>Stage 1 local dashboard — runs all free passive sources and installed enumerators, then optionally probes which hosts are alive.</p>
  <p class="muted kbd-hint">Press <kbd>Ctrl</kbd>+<kbd>K</kbd> to jump anywhere</p>

  <form class="scan-form" id="start-form" onsubmit={onStart}>
    <label class="field">Domain
      <input type="text" name="domain" placeholder="example.com" required autocomplete="off" spellcheck="false" bind:value={domain} />
    </label>
    <label class="field">VDP / policy link (optional)
      <input
        type="text"
        name="policy_url"
        placeholder="https://example.com/vulnerability-disclosure.md"
        autocomplete="off"
        spellcheck="false"
        title="Name the policy that governs this scan. It is fetched once at scan start, stored verbatim on the domain's authorisation record (source: operator), and the discovered subdomains it does not cover become exclusions before any request goes out. Leave empty to use the record the scanner discovers itself (security.txt, platform scope dumps, own-site policy)."
        bind:value={policyUrl}
      />
    </label>
    <p class="muted" style="margin:0.15rem 0 0.6rem">The scan auto-drafts a read-only harness policy from this domain's authorisation record when it reaches live probing. Review it in the scan's Authorization tab; the Agent view loads it.</p>
    {#if subdomainDetected}
      <p class="muted" id="subdomain-hint">Subdomain detected — subdomain discovery will be skipped and this host will be crawled directly.</p>
    {/if}

    <details class="collapsible" id="advanced-options">
      <summary>Advanced Options</summary>
      <div class="toggles" id="source-toggles">
        <label><input type="checkbox" name="live" value="1" bind:checked={live} /> run live check</label>
        <label title="The crawl stage runs straight after live probing. Uncheck to stop after live and start the crawl by hand."><input type="checkbox" name="auto_crawl" value="1" bind:checked={autoCrawl} /> auto-crawl after the live check</label>
        <label title="After passive sources, resolve ~400 common subdomain words via DNS — plus every label in the domain itself (e.g. scanning 'kavayahcybersecurity.in' also tries kavayahcybersecurity.kavayahcybersecurity.in). Finds hosts that no passive source listed. Off by default — active DNS probing is an explicit decision."><input type="checkbox" name="brute" value="1" bind:checked={brute} /> DNS brute-force (+ self-words)</label>
        <label title="Removes the enumeration's per-source timeout, the nuclei target cap and the nuclei stage timeout. Can run for a long time. The URI crawl is always unlimited — it has one mode."><input type="checkbox" name="unlimited" value="1" bind:checked={unlimited} /> unlimited nuclei + enumeration</label>
        <label title="Run the nuclei vulnerability pass after the crawl. Uncheck to stop at crawl results — found URLs, parameters and secrets are unaffected."><input type="checkbox" name="run_nuclei" value="1" bind:checked={runNuclei} /> run nuclei after the crawl</label>
        <label title="Fetch paths robots.txt disallows. Only for a target you are authorised to test — it changes nothing else, and sitemap entries are still read."><input type="checkbox" name="ignore_robots" value="1" bind:checked={ignoreRobots} /> ignore robots.txt</label>
        <label title="Fetch the cross-host scripts pages reference (CDNs, analytics, vendor bundles) and analyse them for routes, params and secrets. On by default: it sends requests to hosts outside your target's scope, and those hosts show as out of scope. Uncheck to stay same-origin only."><input type="checkbox" name="fetch_external_scripts" value="1" bind:checked={fetchExternalScripts} /> fetch third-party scripts</label>
        <label title="Also fetch the domain's archived JS/JSON captures from the Wayback Machine and analyse them for routes, params and secrets. Slower — it finds credentials rotated out of the live bundles. On by default; uncheck for a live-only run."><input type="checkbox" name="archived_bundles" value="1" bind:checked={archivedBundles} /> include archived JS bundles</label>
        <label title="After route verification, replay each verified route with the scan's auth config and unauthenticated; identical 2xx answers are flagged potential_bac. Off by default — an explicit decision for a target you are authorised to test."><input type="checkbox" name="auth_diff" value="1" id="auth-diff-toggle" bind:checked={authDiff} /> auth-diff replay</label>

        {#if authDiff}
          <details class="collapsible" id="secondary-auth-block">
            <summary>Secondary / Low-Priv Auth (Auth-Diff)</summary>
            <p class="muted" style="margin:0.35rem 0 0.6rem">The second identity for the auth-diff replay. Fill it in to compare two real roles (admin vs. low-privilege); leave it empty and the replay compares the primary identity against an unauthenticated client.</p>
            <label class="field">Bearer token (optional)
              <input type="password" name="secondary_auth_bearer" autocomplete="off" placeholder="eyJhbGciOi…" bind:value={secondaryBearer} />
            </label>
            <label class="field">Cookies (JSON array, optional)
              <textarea name="secondary_auth_cookies" rows="3" placeholder={'[{"name":"sid","value":"…"}]'} bind:value={secondaryCookies}></textarea>
            </label>
            <label class="field">Headers (JSON object, optional)
              <textarea name="secondary_auth_headers" rows="3" placeholder={'{"X-Role":"low-priv"}'} bind:value={secondaryHeaders}></textarea>
            </label>
          </details>
        {/if}

        <label title="After the crawl, run safe read-only live checks against high-signal credentials found in JS (GitHub, Slack, Stripe, Google keys). On by default: the checks are read-only and a failed or inconclusive check is never reported as a dead credential. Uncheck to skip."><input type="checkbox" name="verify_secrets" value="1" bind:checked={verifySecrets} /> verify secrets actively</label>
        <label title="After the crawl, collect independent evidence automatically: probe up to 25 responding hosts for OpenAPI specs and pull targeted Wayback history for the domain. Passive sources only; the Evidence tab is then populated without a manual click. On by default; uncheck to skip."><input type="checkbox" name="collect_evidence" value="1" bind:checked={collectEvidence} /> collect evidence (OpenAPI + Wayback)</label>
        <label title="Findings are collected either way — they read responses the crawl already fetched. This adds the requests: each collected parameter and a sample of alive in-scope URLs are replayed once with a harmless canary (jsscan + 8 hex), GET only, to confirm reflection, open redirect, CORS and cache behaviour. Capped at 40 params, 20 redirect params, 1 CORS check per host, 15 cache probes. Off by default."><input type="checkbox" name="confirm_signals" value="1" bind:checked={confirmSignals} /> confirm signals (active)</label>
      </div>

      <div class="external-hosts">
        <label class="field">External hosts allow-list (optional, comma-separated hostnames)
          <input type="text" name="allowed_external_hosts" placeholder="cdn.vendor.example, js.example.org" title="When set and 'fetch third-party scripts' is on, only scripts from these hosts are fetched. Empty fetches every recorded third-party script up to its cap." bind:value={allowedExternalHosts} />
        </label>
      </div>

      <details class="collapsible">
        <summary>Scheduled Monitoring</summary>
        <div class="auth-config" id="monitor-options">
          <label class="field">Re-scan interval (minutes)
            <input type="number" name="schedule_interval_min" min="1" placeholder="off" title="Every N minutes the scheduler starts a fresh scan with the same options. The first run is measured from this scan finishing; restarts do not double-fire." bind:value={scheduleIntervalMin} />
          </label>
          <label class="field">Diff webhook URL (optional)
            <input type="text" name="webhook_url" placeholder="http://127.0.0.1:9000/alerts" title="After each scheduled scan, a compact JSON diff (domain, scan_id, summary, counts) is POSTed here when the run added hosts, secrets, nuclei findings or changed JS content." bind:value={webhookUrl} />
          </label>
          <p class="muted">Leave the interval empty to disable. Prefer a loopback webhook — the scanner signed off remote collection on purpose.</p>
        </div>
      </details>

      <details class="collapsible">
        <summary>Live Probe Tuning</summary>
        <div class="auth-config" id="probe-options">
          <label class="field">DNS resolvers (comma-separated host:port)
            <input type="text" name="dns_resolvers" placeholder="1.1.1.1:53,8.8.8.8:53" title="Extra resolvers consulted before a host is declared dead." bind:value={dnsResolvers} />
          </label>
          <label class="field">Extra probe ports (comma-separated integers)
            <input type="text" name="probe_ports" placeholder="8000,9090" title="Ports swept when a host resolves but answers neither HTTP nor HTTPS. Empty uses the built-in set." bind:value={probePorts} />
          </label>
          <label title="Widen the port sweep beyond the built-in set and use a bigger sweep budget."><input type="checkbox" name="deep" value="1" bind:checked={deep} /> deep port sweep (wider range, more budget)</label>
        </div>
      </details>

      <details class="collapsible">
        <summary>Authentication</summary>
        <div class="auth-config" id="auth-config">
          <label class="field">Cookies (JSON array)
            <textarea name="auth_cookies" rows="3" placeholder={'[{"name":"session","value":"…","domain":".example.com"}]'} bind:value={authCookies}></textarea>
          </label>
          <label class="field">Headers (JSON object)
            <textarea name="auth_headers" rows="2" placeholder={'{"Authorization":"Bearer …"}'} bind:value={authHeaders}></textarea>
          </label>

          <details class="collapsible">
            <summary>Form Login</summary>
            <label class="field">Login URL
              <input type="text" name="auth_form_url" placeholder="https://example.com/login" bind:value={authFormUrl} />
            </label>
            <label class="field">Username
              <input type="text" name="auth_form_username" bind:value={authFormUsername} />
            </label>
            <label class="field">Password
              <input type="password" name="auth_form_password" bind:value={authFormPassword} />
            </label>
            <label class="field">Credential encoding
              <select name="auth_form_content_type" title="form posts application/x-www-form-urlencoded (classic HTML form); json posts an application/json body." bind:value={authFormContentType}>
                <option value="form">form (urlencoded)</option>
                <option value="json">json (application/json)</option>
              </select>
            </label>
            <label class="field">Username Field
              <input type="text" name="auth_form_username_field" bind:value={authFormUsernameField} />
            </label>
            <label class="field">Password Field
              <input type="text" name="auth_form_password_field" bind:value={authFormPasswordField} />
            </label>
            <details class="collapsible">
              <summary>CSRF &amp; token options</summary>
              <label class="field">CSRF Token (optional)
                <input type="text" name="auth_form_csrf_token" bind:value={authFormCsrfToken} />
              </label>
              <label class="field">CSRF Field (optional)
                <input type="text" name="auth_form_csrf_field" bind:value={authFormCsrfField} />
              </label>
              <label class="field">Pre-login URL (optional)
                <input type="text" name="auth_form_pre_login_url" placeholder="https://example.com/login" title="Fetched with the wired cookie jar before the credential POST — seeds session cookies and, with a selector below, captures a dynamic CSRF token." bind:value={authFormPreLoginUrl} />
              </label>
              <label class="field">CSRF Selector (optional)
                <input type="text" name="auth_form_csrf_selector" placeholder="csrf_cookie_name or meta regex" title="A cookie name first, else a regex over the pre-login body (first group wins) whose match becomes the CSRF value." bind:value={authFormCsrfSelector} />
              </label>
              <label class="field">Token JSON path (optional)
                <input type="text" name="auth_form_token_json_path" placeholder="data.accessToken" title="Dot path into the JSON login response; a non-empty string result becomes the Bearer token for the rest of the scan, including mid-crawl 401 recovery." bind:value={authFormTokenJsonPath} />
              </label>
              <label><input type="checkbox" name="auth_form_follow_redirects" value="1" bind:checked={authFormFollowRedirects} /> Follow Redirects</label>
            </details>
          </details>

          <details class="collapsible">
            <summary>Token Refresh (OAuth2)</summary>
            <label class="field">Refresh URL
              <input type="text" name="auth_refresh_url" placeholder="https://example.com/oauth/token" bind:value={authRefreshUrl} />
            </label>
            <label class="field">Refresh Token
              <input type="text" name="auth_refresh_token" bind:value={authRefreshToken} />
            </label>
            <label class="field">Client ID (optional)
              <input type="text" name="auth_client_id" bind:value={authClientId} />
            </label>
            <label class="field">Client Secret (optional)
              <input type="password" name="auth_client_secret" bind:value={authClientSecret} />
            </label>
            <label class="field">Access Token Field
              <input type="text" name="auth_access_token_field" bind:value={authAccessTokenField} />
            </label>
            <label class="field">Interval (seconds)
              <input type="number" name="auth_refresh_interval" bind:value={authRefreshInterval} />
            </label>
          </details>
        </div>
      </details>

      <label class="field" title="0 = never stop. Set to e.g. 50 to stop the crawl automatically when 50 consecutive pages yield no new secrets, routes or parameters.">Stop crawl after N empty pages
        <input type="number" name="stall_pages" min="1" max="500" bind:value={stallPages} />
      </label>
      <p class="muted" style="margin:0.15rem 0 0.4rem">The URI crawl always runs unlimited — no request cap and 20 fetch workers (<code>JSSCAN_MAX_REQUESTS</code> overrides the cap on the Rust server). JS-app hosts crawl first; 401/403 hosts crawl last. The stall gate is the only crawl budget.</p>

      <details class="collapsible">
        <summary>Nuclei Scan (optional)</summary>
        <label class="field">Severities (comma-separated)
          <input type="text" name="nuclei_severities" placeholder="critical,high,medium,low,info" bind:value={nucleiSeverities} />
        </label>
        <label class="field">Tags (comma-separated)
          <input type="text" name="nuclei_tags" placeholder="cve,vuln,misconfiguration,exposure,generic" bind:value={nucleiTags} />
        </label>
        <label class="field">Exclude Tags (comma-separated)
          <input type="text" name="nuclei_exclude_tags" placeholder="dos,intrusive" bind:value={nucleiExcludeTags} />
        </label>
        <details class="collapsible">
          <summary>Advanced nuclei options</summary>
          <label class="field">Concurrency
            <input type="number" name="nuclei_concurrency" placeholder="10" min="1" bind:value={nucleiConcurrency} />
          </label>
          <label class="field">Rate Limit (req/s)
            <input type="number" name="nuclei_rate_limit" placeholder="50" min="1" bind:value={nucleiRateLimit} />
          </label>
          <label class="field">Timeout (seconds)
            <input type="number" name="nuclei_timeout" placeholder="15" min="1" bind:value={nucleiTimeout} />
          </label>
          <label class="field">Retries
            <input type="number" name="nuclei_retries" placeholder="1" min="0" bind:value={nucleiRetries} />
          </label>
          <label class="field">Templates Directory
            <input type="text" name="nuclei_templates_dir" placeholder="/home/kali/nuclei-templates" bind:value={nucleiTemplatesDir} />
          </label>
          <label class="field">Proxy URL
            <input type="text" name="nuclei_proxy_url" placeholder="http://127.0.0.1:8080" bind:value={nucleiProxyUrl} />
          </label>
        </details>
      </details>

      <div class="actions">
        <button type="submit" disabled={starting}>{starting ? 'Starting…' : 'Start scan'}</button>
        <a class="btn secondary" href="#/history">History</a>
      </div>
    </details>
  </form>

  {#if showToolsPanel}
    <div id="tools-panel" class="panel">
      <h2>Tools on this machine</h2>
      {#each registry as tool (tool.name)}{@render toolLine(tool)}{/each}
      {#if kaliTools.length}
        <h2>Kali apt tools</h2>
        {#each kaliTools as tool (tool.name)}{@render toolLine(tool)}{/each}
      {/if}
      {#if nucleiTool}
        <h2>Vulnerability scanning</h2>
        {@render toolLine(nucleiTool)}
      {/if}
    </div>
  {/if}
</section>
