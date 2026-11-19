(() => {
  const app = document.getElementById("app");

  // A failure in one view must not take the whole dashboard down silently.
  //
  // The build-drift watch was first registered with its interval constant
  // declared further down the file, so the call at init hit a temporal dead
  // zone and threw. The launch page had already rendered, and every other
  // page then failed on constants that were never initialised — with no
  // message anywhere. An uncaught error is now reported on screen.
  window.addEventListener("error", (e) => {
    const detail = e?.error?.stack || e?.message || "unknown error";
    console.error("jsscan: uncaught error", e?.error || detail);
    try {
      showToast(`Dashboard error: ${String(detail).split("\n")[0].slice(0, 160)}`, "error");
    } catch (_) { /* the toast itself failed; the console line is the fallback */ }
  });
  window.addEventListener("unhandledrejection", (e) => {
    const detail = e?.reason?.stack || e?.reason?.message || e?.reason || "unknown rejection";
    console.error("jsscan: unhandled rejection", e?.reason);
    try {
      showToast(`Dashboard error: ${String(detail).split("\n")[0].slice(0, 160)}`, "error");
    } catch (_) { /* as above */ }
  });

  // Secrets severity chips are multi-select: the default view is the
  // critical/high/medium set because ~98% of open-on-load rows are low-severity
  // high_entropy_string noise. "all"/"live"/"noise" are exclusive pseudo-entries
  // and "reset" restores the default set.
  const SECRET_SEV_DEFAULT = ["critical", "high", "medium"];
  const secretSeverityToggle = (current, value) => {
    const list = Array.isArray(current) ? current.slice() : [current];
    if (value === "reset") return SECRET_SEV_DEFAULT.slice();
    if (value === "all" || value === "live" || value === "noise") return [value];
    if (list.length === 1 && (list[0] === "all" || list[0] === "live" || list[0] === "noise")) {
      return [value];
    }
    const i = list.indexOf(value);
    if (i >= 0) list.splice(i, 1); else list.push(value);
    return list.length ? list : SECRET_SEV_DEFAULT.slice();
  };

  const state = {
    filter: "all",
    urlFilter: "all",
    urlSort: "count_desc",
    urlPage: 0,
    urlPageSize: 10,
    urlPageData: null,
    urlSearch: "",
    // §3.66: the scan payload is a shell — the two big row tables travel
    // through /secrets and /params when their tab opens, then live here keyed
    // by scan id, so tab chips and repaints never re-read the payload.
    rowsCache: { id: null, params: null, secrets: null, paramsLoading: false, secretsLoading: false, sourcenames: null, moduleexports: null, sourcenamesLoading: false, moduleexportsLoading: false, hosts: null, hostsLoading: false, paramsShowAll: false, secretsShowAll: false, hostsShowAll: false, sourcenamesShowAll: false, moduleexportsShowAll: false, badges: null, badgesLoading: false },
    currentScan: null,
    es: null,
    nucleiSeverity: "all",
    scanTab: "hosts",
    paramTypeFilter: "all",
    paramGroup: "type",
    paramVerifiedMethods: false,
    paramBound: "all",
    paramKind: "all",
    secretSeverity: SECRET_SEV_DEFAULT.slice(),
    secretGroup: "value",
    agentModel: null,
    authDiffFilter: "all",
    authDiffRows: [],
    authDiffDomain: "",
    diffOtherId: null,
    compareOptions: [],
    selectedScans: new Set(),
    // Authorization tab: last fetched /api/vdp payload, keyed by domain so a
    // repaint or tab switch can render it without re-running the lookup.
    authData: null,
    // Evidence tab: stored OpenAPI/Wayback rows for the current scan, loaded
    // separately from the scan payload. evidenceSource is a client-side filter.
    evidenceData: null,
    evidenceSource: "all",
    evidenceUseAuth: false,
    evidenceBearer: "",
    // Persistent, non-toast warnings for the scan being viewed (e.g. nuclei missing).
    // Kept on state so a repaint re-renders them instead of losing them.
    scanWarnings: [],
    // Agent view (Pi harness telemetry): the live/pause toggle and kind filter
    // survive polling repaints; the log itself is refetched each tick.
    agentPaused: false,
    agentKind: "all",
    // Platform shell: the tool list and the platform name from /api/modules.
    // Cached so the header switcher and the picker never refetch per repaint.
    modules: null,
    profiles: null,
    allSources: null,
    allTools: null,
    brand: "",
  };

  const LAB_AUTHORIZATION = "Lab mode — authorized test network";
  let engagementQueueTimer = null;
  let engagementAssessTimer = null;
  // Which section of an engagement is open. Keyed by engagement id so a
  // re-render after a check keeps the operator where they were.
  const engagementTabs = new Map();

  // Initialize theme from localStorage or default to dark
  function initTheme() {
    const savedTheme = localStorage.getItem("theme") || "light";
    document.documentElement.dataset.theme = savedTheme;
    updateThemeToggle(savedTheme);
  }

  function updateThemeToggle(theme) {
    const toggle = document.getElementById("theme-toggle");
    if (!toggle) return;
    const icon = toggle.querySelector(".theme-icon");
    const text = toggle.querySelector(".theme-text");
    if (theme === "dark") {
      icon.textContent = "🌙";
      text.textContent = "Light";
      toggle.title = "Switch to light mode (T)";
      toggle.setAttribute("aria-pressed", "true");
    } else {
      icon.textContent = "☀️";
      text.textContent = "Dark";
      toggle.title = "Switch to dark mode (T)";
      toggle.setAttribute("aria-pressed", "false");
    }
  }

  function toggleTheme() {
    const current = document.documentElement.dataset.theme || "dark";
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("theme", next);
    updateThemeToggle(next);
  }

  // Toast notifications
  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    // Identical live toasts replace instead of stacking (rapid clicks, SSE retries).
    const dup = [...container.children].find((t) => t.textContent === message && t.classList.contains(type));
    if (dup) dup.remove();
    container.appendChild(toast);
    while (container.children.length > 4) container.firstElementChild.remove();
    
    // Auto-remove after 5 seconds
    setTimeout(() => {
      toast.style.animation = "slide-in 0.3s ease reverse";
      setTimeout(() => toast.remove(), 300);
    }, 5000);
  }

  // Scan-level warnings that must outlive a repaint. Toasts auto-dismiss; these do
  // not, because a skipped stage changes how the whole result should be read.
  function addScanWarning(message) {
    if (!message) return;
    if (!state.scanWarnings.includes(message)) state.scanWarnings.push(message);
  }

  // Keyboard shortcut help overlay
  function showShortcutHelp() {
    const overlay = document.getElementById("shortcut-help-overlay");
    if (overlay) {
      overlay.classList.remove("hidden");
      overlay.querySelector("#close-shortcut-help")?.focus();
    }
  }

  function hideShortcutHelp() {
    const overlay = document.getElementById("shortcut-help-overlay");
    if (overlay) overlay.classList.add("hidden");
  }

  // Global keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    // Ctrl/Cmd + K for command palette
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (paletteDOM && !paletteDOM.hidden) closePalette();
      else openPalette();
      return;
    }

    // Ignore shortcuts when typing in inputs
    if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA" || e.target.isContentEditable) {
      return;
    }

    switch (e.key.toLowerCase()) {
      case "t":
        e.preventDefault();
        toggleTheme();
        break;
      case "n":
        if (location.hash === "#/scan") {
          e.preventDefault();
          const input = document.querySelector("input[name=domain]");
          if (input) input.focus();
        }
        break;
      case "h":
        if (location.hash !== "#/history") {
          e.preventDefault();
          location.hash = "#/history";
        }
        break;
      case "/":
        if (location.hash.includes("/scan/") && location.hash.includes("/urls")) {
          e.preventDefault();
          const searchInput = document.querySelector("#url-search-form input[name=q]");
          if (searchInput) searchInput.focus();
        }
        break;
      case "?":
        e.preventDefault();
        showShortcutHelp();
        break;
      case "escape":
        hideShortcutHelp();
        closePalette();
        closeReplayModal();
        break;
    }
  });

  // Initialize theme on load
  initTheme();

  // Wire up theme toggle
  document.getElementById("theme-toggle")?.addEventListener("click", toggleTheme);
  document.getElementById("close-shortcut-help")?.addEventListener("click", hideShortcutHelp);
  document.getElementById("shortcut-help-overlay")?.addEventListener("click", (e) => {
    if (e.target === e.currentTarget) hideShortcutHelp();
  });

  // Copy-cURL buttons are re-rendered constantly (tab switches, filters), so the
  // listener is delegated once on the document instead of per paint.
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("button.copy-curl");
    if (!btn) return;
    const cmd = btn.getAttribute("data-curl") || "";
    try {
      await navigator.clipboard.writeText(cmd);
      showToast("Copied cURL", "ok");
    } catch {
      showToast("Clipboard unavailable — copy the skeleton instead", "error");
    }
  });

  document.addEventListener("click", (e) => {
    // "Show all" on a capped tab table (§3.106): the rows are already in
    // memory, so this is a pure re-render — the flag lives on rowsCache and
    // resets with the scan visit.
    const expander = e.target.closest("button[data-expand-rows]");
    if (expander) {
      const key = expander.getAttribute("data-expand-rows");
      if (state.rowsCache) state.rowsCache[key + "ShowAll"] = true;
      if (state.currentScan) paintScan(state.currentScan);
    }
  });

  document.addEventListener("click", async (e) => {
    // "Show all" on a capped diff table: the remaining rows are already in memory, so this
    // is a pure re-render — no refetch, and the button disappears with the cap message.
    const showAll = e.target.closest("button.diff-show-all");
    if (showAll) {
      const key = showAll.getAttribute("data-diff-key");
      const entry = diffRegistry.get(key);
      const holder = document.getElementById(key);
      if (entry && holder) {
        holder.innerHTML = diffTable(entry.rows, entry.cols);
        diffRegistry.delete(key);
        showAll.closest(".diff-more")?.remove();
      }
      return;
    }

    const copyRaw = e.target.closest("button.copy-raw");
    if (copyRaw) {
      try {
        await navigator.clipboard.writeText(copyRaw.getAttribute("data-raw") || "");
        showToast("Copied raw HTTP", "ok");
      } catch {
        showToast("Clipboard unavailable", "error");
      }
      return;
    }

    const replayOne = e.target.closest("button.replay-one");
    if (replayOne) {
      const scanID = replayOne.getAttribute("data-scan");
      const skeleton = replayOne.getAttribute("data-skeleton") || "";
      const endpoint = replayOne.getAttribute("data-endpoint") || "";
      const payload = skeleton ? { skeletons: [skeleton] } : { urls: [endpoint] };
      if (e.shiftKey) {
        // Shift-click aims the dialog at this one row instead of firing immediately.
        openReplayModal({ id: scanID }, { payload, label: endpoint || skeleton });
        return;
      }
      await replayThroughProxy(scanID, payload, replayOne);
      return;
    }

    const replayURL = e.target.closest("button.replay-url");
    if (replayURL) {
      const scanID = replayURL.getAttribute("data-scan");
      const url = replayURL.getAttribute("data-url") || "";
      if (e.shiftKey) {
        openReplayModal({ id: scanID }, { payload: { urls: [url] }, label: url });
        return;
      }
      await replayThroughProxy(scanID, { urls: [url] }, replayURL);
      return;
    }

    const verifyBtn = e.target.closest("button.verify-secrets-now");
    if (verifyBtn) {
      const scanID = verifyBtn.getAttribute("data-scan");
      verifyBtn.disabled = true;
      verifyBtn.textContent = "Verifying…";
      try {
        const res = await api(`/api/scans/${scanID}/verify-secrets`, { method: "POST", body: "{}" });
        const live = res.verified ?? 0;
        const notConfirmed = res.not_confirmed ?? res.rejected ?? 0;
        showToast(`Checked ${res.checked ?? 0} credential(s): ${live} live, ${notConfirmed} not confirmed`, live ? "ok" : "info");
        // §3.66: the pass just rewrote verdicts on the stored rows — drop the
        // cached secret rows (and the badge) so the tab refetches instead of
        // showing verdicts the pass replaced.
        if (state.rowsCache.id === scanID) {
          state.rowsCache.secrets = null;
          state.rowsCache.badges = null;
        }
        if (res.scan) paintScan(res.scan);
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        verifyBtn.disabled = false;
        verifyBtn.textContent = "Verify Secrets Now";
      }
      return;
    }
  });

  // Secondary auth only matters when auth-diff is on, so the block stays hidden until the
  // checkbox is ticked (and keeps whatever was typed if it is toggled back off).
  document.addEventListener("change", (e) => {
    if (e.target && e.target.id === "auth-diff-toggle") {
      const block = document.getElementById("secondary-auth-block");
      if (block) block.hidden = !e.target.checked;
    }
  });

  window.addEventListener("hashchange", route);
  // The first render happens at the end of this block, not here: a route can
  // reach state that is declared further down (the poll timers), and reading
  // a `let` before its declaration is a temporal-dead-zone error that kills
  // the whole view. Opening the dashboard straight onto #/agent used to leave
  // a blank page for exactly that reason.
  //
  // The Pi pill polls on every route, not just the Agent page: whether a
  // harness session is alive (and armed) is useful at a glance.
  function hashParts() {
    const hash = location.hash.replace(/^#/, "") || "/";
    const qIndex = hash.indexOf("?");
    const path = qIndex >= 0 ? hash.slice(0, qIndex) : hash;
    return path.split("/").filter(Boolean);
  }

  // ── build drift ────────────────────────────────────────────────────────
  // The shell carries the build it was served with; the server reports the
  // build it is serving now. When they differ, the dashboard was rebuilt
  // under this tab and everything on screen may be stale.

  function pageBuild() {
    const meta = document.querySelector('meta[name="jsscan-build"]');
    return meta ? String(meta.content || "") : "";
  }

  function showBuildDrift(serverBuild) {
    if (document.getElementById("build-drift")) return;
    const el = document.createElement("div");
    el.id = "build-drift";
    el.className = "build-drift";
    el.setAttribute("role", "status");
    el.innerHTML = `
      <span>⚠ The dashboard was rebuilt while this tab was open — the numbers on screen may be stale.</span>
      <button type="button" class="btn" id="build-drift-reload">Reload</button>
      <button type="button" class="btn secondary" id="build-drift-dismiss">Dismiss</button>`;
    document.body.appendChild(el);
    el.querySelector("#build-drift-reload")?.addEventListener("click", () => location.reload());
    el.querySelector("#build-drift-dismiss")?.addEventListener("click", () => el.remove());
  }

  async function checkBuildDrift() {
    const mine = pageBuild();
    if (!mine) return;
    try {
      const res = await api("/api/build");
      const server = String(res?.build || "");
      if (server && server !== mine) showBuildDrift(server);
    } catch (_) { /* the dashboard is down; nothing to say about drift */ }
  }

  function startBuildWatch() {
    setInterval(checkBuildDrift, 60000);
    // Coming back to a tab is the moment a stale page is most likely to be
    // believed, so check on the way in.
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) checkBuildDrift();
    });
    window.addEventListener("focus", checkBuildDrift);
  }

  // True when the hash still matches the scan view an SSE subscription is allowed to repaint.
  function sseViewMatches(id, view) {
    const parts = hashParts();
    if (parts[0] !== "scan" || parts[1] !== id) return false;
    if (view === "urls") return parts[2] === "urls";
    if (view === "hosts") return parts.length === 2;
    return false;
  }

  function route() {
    closeES();
    const hash = location.hash.replace(/^#/, "") || "/";
    // Query lives after the first "?" so `#/scan/{id}/diff?other={id}` keeps a clean path.
    const qIndex = hash.indexOf("?");
    const query = new URLSearchParams(qIndex >= 0 ? hash.slice(qIndex + 1) : "");
    const parts = (qIndex >= 0 ? hash.slice(0, qIndex) : hash).split("/").filter(Boolean);
    document.title = parts.length === 0 ? `Tools · ${state.brand || "Attack Surface Platform"}`
      : parts[0] === "history" ? "Run History · JS Scanner"
      : parts[0] === "agent" ? "Agent activity · JS Scanner"
      : parts[0] === "scan" ? "Scan · JS Scanner"
      : parts[0] === "m" ? `VAPT Assistant · ${state.brand || "Attack Surface Platform"}`
      : "JS Scanner";
    updateChrome(parts);
    if (parts.length === 0) return renderToolPicker();
    if (parts[0] === "history") return renderHistory();
    if (parts[0] === "agent") return renderAgent();
    if (parts[0] === "m" && parts[1] === "netvapt" && parts[2] === "engagements" && parts[3]) {
      return renderEngagement(parts[3]);
    }
    if (parts[0] === "m" && parts[1] === "netvapt" && parts[2] === "engagements") {
      return renderEngagements();
    }
    if (parts[0] === "m" && parts[1] === "netvapt" && parts[2]) return renderNetRun(parts[2]);
    if (parts[0] === "m" && parts[1] === "netvapt") return renderNetRecon();
    if (parts[0] === "scan" && parts[1] && parts[2] === "urls") return renderURIs(parts[1]);
    if (parts[0] === "scan" && parts[1] && parts[2] === "tls") return renderTLS(parts[1]);
    if (parts[0] === "scan" && parts[1] && parts[2] === "nuclei") return renderNuclei(parts[1]);
    if (parts[0] === "scan" && parts[1] && parts[2] === "authdiff") return renderAuthDiff(parts[1]);
    if (parts[0] === "scan" && parts[1] && parts[2] === "signals") return renderSignals(parts[1]);
    if (parts[0] === "scan" && parts[1] && parts[2] === "diff") return renderDiff(parts[1], query.get("other") || "");
    if (parts[0] === "scan" && parts[1]) return renderScan(parts[1]);
    if (parts[0] === "scan") return renderHome();
    return renderToolPicker();
  }

  // ── platform shell: tools ────────────────────────────────────────────────
  // The server owns the tool list (/api/modules); the shell only renders it.
  // One fetch fills the header switcher and the picker, so a tool shows up on
  // the site as soon as it is registered — no markup edit, no new route.

  let modulesPromise = null;

  function loadModules() {
    if (state.modules) return Promise.resolve(state.modules);
    if (!modulesPromise) modulesPromise = fetchModules();
    return modulesPromise;
  }

  async function fetchModules() {
    try {
      const res = await api("/api/modules");
      state.modules = arr(res?.modules);
      if (res?.brand) state.brand = String(res.brand);
    } catch (_) {
      // The dashboard is up but the registry is not: an empty list is honest,
      // and the scanner's own routes still work when opened directly.
      state.modules = [];
    }
    paintToolSwitcher();
    return state.modules;
  }

  // The netvapt scan-profile catalog. The server owns it; the dashboard renders
  // whatever it returns so a new profile needs no UI edit.
  let profilesPromise = null;
  async function ensureProfiles() {
    if (state.profiles?.length) return state.profiles;
    if (!profilesPromise) {
      profilesPromise = api("/api/m/netvapt/profiles")
        .then((res) => {
          state.profiles = arr(res?.profiles);
          return state.profiles;
        })
        .catch(() => {
          state.profiles = state.profiles || [];
          return state.profiles;
        });
    }
    return profilesPromise;
  }

  function profileOptions(profiles, selected) {
    const list = profiles?.length
      ? profiles
      : [{ id: "probe", name: "Probe · service ports", description: "" }];
    return list
      .map((profile) => `<option value="${esc(profile.id)}" title="${esc(profile.description || "")}"${profile.id === selected ? " selected" : ""}>${esc(profile.name)}</option>`)
      .join("");
  }

  // The tool whose page is open, by module id: netvapt routes name netvapt,
  // scanner routes name jsscan, the Tools landing names none (keep the default).
  function currentModuleId() {
    const parts = (location.hash.replace(/^#/, "") || "/").split("?")[0].split("/").filter(Boolean);
    if (parts[0] === "m") return "netvapt";
    if (parts[0] === "scan" || parts[0] === "history" || parts[0] === "agent") return "jsscan";
    return "";
  }

  function syncToolSwitcher() {
    const sel = document.getElementById("tool-switcher");
    // The smoke's minimal DOM stands in for the select without an options list;
    // a switcher with nothing to pick has nothing to sync.
    if (!sel || !sel.options) return;
    const current = currentModuleId();
    // Indexed iteration, not a spread: the smoke's minimal DOM stands in for the
    // select with an array-like whose options are not iterable.
    let optionExists = false;
    for (let i = 0; i < sel.options.length; i++) {
      if (sel.options[i].value === current) {
        optionExists = true;
        break;
      }
    }
    if (current && optionExists) {
      sel.value = current;
    }
    // On the Tools landing the tool cards are the navigation: a header link to
    // the same place is a duplicate, so it hides there and returns on pages
    // inside a module (where it is the way back).
    document.querySelectorAll("#module-nav [data-module-link]").forEach((a) => {
      a.hidden = current === "";
      if (a.dataset.moduleLink === current) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  function paintToolSwitcher() {
    const mods = state.modules || [];
    const sel = document.getElementById("tool-switcher");
    if (sel) {
      // Group by category so a Network VAPT tool and a web tool are not a flat
      // list of equals. First-seen order keeps the server's ordering.
      const groups = [];
      const byCat = new Map();
      mods.forEach((m) => {
        const cat = m.category || "Other";
        if (!byCat.has(cat)) { byCat.set(cat, []); groups.push(cat); }
        byCat.get(cat).push(m);
      });
      sel.innerHTML = groups.map((cat) => `<optgroup label="${esc(cat)}">${byCat.get(cat)
        .map((m) => `<option value="${esc(m.id)}"${m.default ? " selected" : ""}>${esc(m.name || m.id)}</option>`)
        .join("")}</optgroup>`).join("");
      // One tool is not a choice; the switcher appears with the second one.
      sel.hidden = mods.length < 2;
      // First boot onto a module page: route() ran before these options existed,
      // so the route-sync is applied here again, now that they are real.
      syncToolSwitcher();
    }
    if (state.brand) {
      document.querySelectorAll("[data-brand]").forEach((el) => { el.textContent = state.brand; });
      if (!hashParts().length) document.title = `Tools · ${state.brand}`;
    }
  }

  function renderToolPicker() {
    app.innerHTML = `
      <section class="tool-picker" id="tool-picker">
        <header class="tool-picker-head">
          <h1>Tools</h1>
          <p>One local site for every scanner in this build. Each tool runs on loopback against the same data directory.</p>
        </header>
        <div class="tool-catalog" id="tool-grid"><p class="muted">Loading…</p></div>
      </section>`;
    loadModules().then(() => {
      const grid = document.getElementById("tool-grid");
      if (!grid) return; // the view was left while the fetch was in flight
      const mods = state.modules || [];
      const card = (m) => {
        const name = esc(m.name || m.id);
        const summary = esc(m.summary || "");
        const badge = m.default ? `<span class="badge">default</span>` : ``;
        if (!m.home_href) {
          return `<div class="tool-card is-api" data-tool-id="${esc(m.id)}">
            <span class="tool-card-top"><span class="tool-card-name">${name}</span><span class="badge">API only</span></span>
            <span class="tool-card-summary">${summary}</span>
            <span class="tool-card-go muted">No dashboard view</span>
          </div>`;
        }
        return `<a class="tool-card" href="${esc(m.home_href)}" data-tool-id="${esc(m.id)}">
            <span class="tool-card-top"><span class="tool-card-name">${name}</span>${badge}</span>
            <span class="tool-card-summary">${summary}</span>
            <span class="tool-card-go">Open →</span>
          </a>`;
      };
      const groups = [];
      const byCat = new Map();
      mods.forEach((m) => {
        const cat = m.category || "Other";
        if (!byCat.has(cat)) { byCat.set(cat, []); groups.push(cat); }
        byCat.get(cat).push(m);
      });
      const empty = mods.length
        ? ""
        : `<p class="muted" style="margin:0 0 18px">No tools are registered on this build. Compose one below.</p>`;
      grid.innerHTML = `${empty}${groups.map((cat) => `
        <section class="tool-group" data-category="${esc(cat)}">
          <h2 class="tool-group-title">${esc(cat)}</h2>
          <div class="tool-grid">${byCat.get(cat).map(card).join("")}</div>
        </section>`).join("")}
        <section class="tool-group tool-add-group">
          <h2 class="tool-group-title">Extend</h2>
          <button type="button" class="tool-card add-tool" id="tool-add">
            <span class="add-tool-mark" aria-hidden="true">+</span>
            <span class="add-tool-copy">
              <span class="tool-card-name">Add a tool</span>
              <span class="tool-card-summary">Compose a module descriptor, copy the registration contract, and plug a new scanner into this dashboard.</span>
            </span>
            <span class="tool-card-go">Blueprint →</span>
          </button>
        </section>`;
      document.getElementById("tool-add")?.addEventListener("click", openToolBlueprint);
    });
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try { document.execCommand("copy"); } catch (_) {}
      area.remove();
    }
    showToast("Copied");
  }

  // A blueprint, not a fake installer: the registry is code, so this composes the
  // descriptor an operator hands to the registration point and shows the contract
  // a new tool has to honour. No table, route or module is created here.
  function openToolBlueprint() {
    const wrap = document.createElement("div");
    wrap.className = "modal-backdrop";
    wrap.innerHTML = `
      <div class="modal tool-blueprint" role="dialog" aria-modal="true" aria-label="Add a tool">
        <header class="blueprint-head">
          <span class="blueprint-mark" aria-hidden="true">+</span>
          <div>
            <h3>Add a tool</h3>
            <p>Each tool is a module: its own id, its own <code>/api/m/&lt;id&gt;</code> routes and tables. Draft the descriptor, then register it in code — the dashboard reads the registry from <code>/api/modules</code>.</p>
          </div>
        </header>
        <div class="blueprint-fields">
          <label>Tool id <input type="text" id="bp-id" value="my-scanner" spellcheck="false" autocomplete="off" /></label>
          <label>Name <input type="text" id="bp-name" value="My Scanner" /></label>
          <label>Category <input type="text" id="bp-cat" value="Custom" /></label>
          <label>Summary <input type="text" id="bp-summary" value="A new scanner registered beside JS Scanner and the VAPT Assistant." /></label>
        </div>
        <div class="blueprint-contract">
          <span class="blueprint-k">Registration contract</span>
          <ul>
            <li>Mount under <code>/api/m/&lt;id&gt;</code>; the root <code>/api/...</code> namespace belongs to the scanner.</li>
            <li>Own your tables; never add columns to <code>scans</code>.</li>
            <li>Register in <code>crates/jsscan-server/src/modules.rs</code> (Rust) or <code>cmd/serve/modules.go</code> (Go), then rebuild.</li>
          </ul>
        </div>
        <pre class="blueprint-json" id="bp-json"></pre>
        <div class="actions">
          <button type="button" class="btn ghost" data-act="close">Close</button>
          <button type="button" class="btn secondary" id="bp-copy-code">Copy registration</button>
          <button type="button" class="btn primary" id="bp-copy-json">Copy descriptor</button>
        </div>
      </div>`;
    document.body.appendChild(wrap);
    const close = () => { wrap.remove(); document.removeEventListener("keydown", onKey, true); };
    const onKey = (event) => {
      if (event.key === "Escape") { event.stopPropagation(); close(); }
    };
    document.addEventListener("keydown", onKey, true);
    wrap.addEventListener("click", (event) => { if (event.target === wrap) close(); });
    wrap.querySelector('[data-act="close"]').addEventListener("click", close);

    const fields = () => {
      const id = (document.getElementById("bp-id").value || "")
        .trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "my-scanner";
      return {
        id,
        name: document.getElementById("bp-name").value.trim() || "My Scanner",
        category: document.getElementById("bp-cat").value.trim() || "Custom",
        summary: document.getElementById("bp-summary").value.trim(),
      };
    };
    const update = () => {
      const d = fields();
      document.getElementById("bp-json").textContent = JSON.stringify({
        id: d.id,
        name: d.name,
        category: d.category,
        summary: d.summary,
        home_href: `#/m/${d.id}`,
        default: false,
      }, null, 2);
    };
    ["bp-id", "bp-name", "bp-cat", "bp-summary"].forEach((id) => {
      document.getElementById(id)?.addEventListener("input", update);
    });
    update();

    document.getElementById("bp-copy-json").addEventListener("click", () => {
      copyText(document.getElementById("bp-json").textContent);
    });
    document.getElementById("bp-copy-code").addEventListener("click", () => {
      const d = fields();
      const quoted = (value) => String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      copyText(`Descriptor::new(
    "${quoted(d.id)}",
    "${quoted(d.name)}",
    "${quoted(d.summary)}",
    "${quoted(d.category)}",
)
.with_home("#/m/${d.id}")`);
    });
    document.getElementById("bp-id")?.focus();
  }

  // ── Network VAPT: device discovery ───────────────────────────────────────
  // The view starts runs, polls their status and renders what the server
  // stored. It never sends a packet itself — the Rust helper owns the wire, and
  // the server owns the scope check.

  function netDuration(ms) {
    if (!Number.isFinite(ms) || ms < 0) return "—";
    if (ms < 1000) return `${Math.round(ms)} ms`;
    const s = ms / 1000;
    if (s < 60) return `${s.toFixed(1)} s`;
    const m = Math.floor(s / 60);
    return `${m}m ${Math.round(s - m * 60)}s`;
  }

  // netRunTook prefers the helper's own runtime; a queued or running run has no
  // duration yet, so it shows how long it has been going instead.
  function netRunTook(run) {
    if (run.duration_ms > 0) return netDuration(run.duration_ms);
    if (run.created_at && (run.status === "queued" || run.status === "running")) {
      const started = Date.parse(run.created_at);
      if (!Number.isNaN(started)) return `${netDuration(Math.max(0, Date.now() - started))}…`;
    }
    return "—";
  }

  // A multi-target run is one row, not a wall of comma-separated /32s. Keep the
  // full list in `title` (and in the run-page disclosure), and show a short label.
  function netTargets(cidr) {
    const items = String(cidr || "").split(",").map((item) => item.trim()).filter(Boolean);
    return {
      items,
      count: items.length,
      label: items.length > 2 ? `${items[0]} +${items.length - 1}` : items.join(", "),
    };
  }

  // nmap/RustScan/Naabu do not expose the helper's packet counter; a literal 0
  // would read as "sent no packets", which is wrong.
  function netPackets(run) {
    return run.engine && run.engine !== "netprobe" ? "—" : (run.packets_sent || 0);
  }

  function netStatusBadge(status) {
    const cls = status === "done" ? "ok"
      : status === "error" ? "bad"
      : status === "cancelled" ? "warn"
      : "live";
    return `<span class="badge ${cls}">${esc(status || "unknown")}</span>`;
  }

  // What a recon-first VAPT flags before any exploit work: services that should not
  // be reachable from the assessed segment. Labels are deliberately plain.
  function netRisks(host) {
    const open = new Set(
      arr(host.ports).filter((port) => port.state === "open").map((port) => Number(port.port)),
    );
    const risks = [];
    const add = (label, level, ports) => {
      if (ports.some((port) => open.has(port))) risks.push([label, level]);
    };
    add("SMB", "bad", [445]);
    add("RDP", "bad", [3389]);
    add("WinRM", "bad", [5985, 5986]);
    add("Telnet", "bad", [23]);
    add("FTP", "warn", [21]);
    add("Database", "warn", [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]);
    add("Printer", "warn", [631, 9100]);
    add("Admin UI", "warn", [8080, 8443, 9000, 9090, 10000]);
    add("NFS", "warn", [2049]);
    add("VNC", "warn", [5900, 5901]);
    return risks;
  }

  async function renderNetRecon() {
    app.innerHTML = `
      <section class="netvapt" id="netvapt-view">
        <p><a class="btn secondary" href="#/m/netvapt/engagements">← VAPT Assistant</a></p>
        <header class="netvapt-head">
          <h1>Network discovery</h1>
          <p>Step 1 — identify the devices on the segment. Passive-first: ARP, mDNS, SSDP, NBNS and DHCP traffic already reveal most devices for zero packets, and TCP is probed only on hosts that answered ARP. Then create an engagement and set scope.</p>
        </header>
        <form class="netvapt-form" id="netvapt-form">
          <label class="field">Interface
            <select id="netvapt-iface" required><option value="">Loading…</option></select>
          </label>
          <label class="field" title="Built-in uses the raw-socket helper (passive names, MACs, OS hints). nmap, RustScan and Naabu are external scanners; they report ports only, then the server adds MAC/vendor/names.">Engine
            <select id="netvapt-engine">
              <option value="netprobe" selected>Built-in (netprobe)</option>
              <option value="nmap">nmap</option>
              <option value="rustscan">RustScan</option>
              <option value="naabu">Naabu</option>
            </select>
          </label>
          <label class="field" title="Profiles choose the port strategy. The catalog comes from the server; wide profiles need nmap or RustScan.">Profile
            <select id="netvapt-profile"><option value="probe">Probe · service ports</option></select>
          </label>
          <label class="field">Network(s)
            <input id="netvapt-cidr" list="netvapt-cidrs" placeholder="192.168.29.0/24 or 192.168.29.5,192.168.29.9" required autocomplete="off" spellcheck="false" />
            <datalist id="netvapt-cidrs"></datalist>
          </label>
          <label class="field">Listen first
            <select id="netvapt-passive">
              <option value="15000">15 s</option>
              <option value="30000" selected>30 s</option>
              <option value="60000">60 s</option>
            </select>
          </label>
          <label class="netvapt-check" title="Use when the target network is behind the default gateway rather than on the interface's own segment. ARP cannot cross a router, so discovery switches to TCP.">
            <input type="checkbox" id="netvapt-routed" />
            <span>Route through the gateway</span>
          </label>
          <label class="netvapt-check" title="After the port scan, run nmap -sV over the open ports to label services and versions. Silently skipped when nmap is not installed.">
            <input type="checkbox" id="netvapt-services" checked />
            <span>Service detection</span>
          </label>
          <button class="btn primary" type="submit" id="netvapt-start">Start discovery</button>
        </form>
        <p class="netvapt-error" id="netvapt-error" hidden></p>
        <h2 class="netvapt-sub">Runs</h2>
        <div id="netvapt-runs"><p class="muted">Loading…</p></div>
        <h2 class="netvapt-sub">VAPT engagements</h2>
        <div id="netvapt-engagements"><p class="muted">Loading…</p></div>
      </section>`;

    const errEl = document.getElementById("netvapt-error");
    const showErr = (msg) => { if (errEl) { errEl.hidden = false; errEl.textContent = msg; } };

    try {
      const [res, profiles] = await Promise.all([
        api("/api/m/netvapt/interfaces"),
        ensureProfiles(),
      ]);
      const ifaces = arr(res?.interfaces);
      // An empty picker alone reads as "this host has no LAN"; the endpoint's
      // reason names a missing helper or a permission problem.
      if (res?.error) showErr(res.error);
      const profileSel = document.getElementById("netvapt-profile");
      if (profileSel) profileSel.innerHTML = profileOptions(profiles, "probe");
      const ifaceSel = document.getElementById("netvapt-iface");
      const cidrSel = document.getElementById("netvapt-cidr");
      const fillCidrs = (name) => {
        const entry = ifaces.find((i) => i.name === name);
        const cidrs = arr(entry?.cidrs);
        const list = document.getElementById("netvapt-cidrs");
        if (list) list.innerHTML = cidrs.map((c) => `<option value="${esc(c)}"></option>`).join("");
        // Suggestions, not a whitelist: the field is editable so an operator can
        // type a narrower prefix (down to a single /32) on this interface.
        if (cidrSel) cidrSel.value = cidrs[0] || "";
      };
      if (ifaceSel) {
        ifaceSel.innerHTML = ifaces.length
          ? ifaces.map((i) => `<option value="${esc(i.name)}">${esc(i.name)}${i.address ? ` — ${esc(i.address)}` : ""}</option>`).join("")
          : `<option value="">No usable interface</option>`;
        ifaceSel.onchange = () => fillCidrs(ifaceSel.value);
        if (ifaces.length) fillCidrs(ifaces[0].name);
      }
    } catch (err) {
      showErr(err.message);
    }

    document.getElementById("netvapt-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const iface = document.getElementById("netvapt-iface")?.value || "";
      const cidr = document.getElementById("netvapt-cidr")?.value || "";
      const passive = Number(document.getElementById("netvapt-passive")?.value || 30000);
      const routed = !!document.getElementById("netvapt-routed")?.checked;
      const services = !!document.getElementById("netvapt-services")?.checked;
      let engine = document.getElementById("netvapt-engine")?.value || "netprobe";
      const profile = document.getElementById("netvapt-profile")?.value || "probe";
      const targets = cidr.split(/[\s,]+/).filter(Boolean);
      if (!targets.length) {
        showErr("Enter at least one network or IP address.");
        return;
      }
      if (targets.length > 1 && engine === "netprobe") {
        showErr("Multiple targets need nmap, RustScan or Naabu — switch the engine.");
        return;
      }
      const profileMeta = (state.profiles || []).find((entry) => entry.id === profile);
      const externalOnly = profileMeta
        ? !!profileMeta.external_only
        : profile === "full" || profile === "top1000";
      if (externalOnly && engine === "netprobe") {
        engine = "nmap";
        const engineSel = document.getElementById("netvapt-engine");
        if (engineSel) engineSel.value = "nmap";
      }
      const btn = document.getElementById("netvapt-start");
      if (errEl) errEl.hidden = true;
      if (btn) btn.disabled = true;
      try {
        const res = await api("/api/m/netvapt/runs", {
          method: "POST",
          body: JSON.stringify({
            cidr,
            iface,
            routed,
            passive_ms: passive,
            engine,
            profile,
            service_detection: services,
          }),
        });
        location.hash = `#/m/netvapt/${res.id}`;
      } catch (err) {
        showErr(err.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    renderNetRuns();
    renderNetEngagements();
  }

  async function renderNetEngagements() {
    const box = document.getElementById("netvapt-engagements");
    if (!box) return;
    try {
      const res = await api("/api/m/netvapt/engagements");
      const list = arr(res?.engagements);
      if (!list.length) {
        box.innerHTML = `<p class="muted">No engagements yet — open a discovery run and press Create VAPT engagement.</p>`;
        return;
      }
      box.innerHTML = `<table class="table netvapt-table engagements-table">
        <thead><tr><th>Name</th><th>Network</th><th>Status</th><th>Hypotheses</th><th>Findings</th><th>Budget</th><th>Started</th></tr></thead>
        <tbody>${list.map((eng) => `<tr>
          <td><a href="#/m/netvapt/engagements/${esc(eng.id)}">${esc(eng.name)}</a></td>
          <td class="mono netvapt-cidr" title="${esc(eng.cidr || "")}">${esc(eng.cidr || "—")}</td>
          <td>${netStatusBadge(eng.status)}</td>
          <td>${eng.hypothesis_count || 0}</td>
          <td>${eng.finding_count || 0}</td>
          <td class="muted netvapt-budget"><span>${eng.tokens_used || 0}/${eng.token_budget || 0}</span><span class="netvapt-budget-detail">in ${eng.input_tokens || 0} · out ${eng.output_tokens || 0} · ${eng.context_tokens || 0} ctx · ${eng.assistant_calls || 0} calls</span></td>
          <td class="muted netvapt-when">${esc(fmtTime(eng.created_at))}</td>
        </tr>`).join("")}</tbody></table>`;
    } catch (err) {
      box.innerHTML = `<p class="empty">${esc(err.message)}</p>`;
    }
  }

  let netRunsLimit = 10;
  let netRunsPage = 0;

  async function renderNetRuns() {
    const box = document.getElementById("netvapt-runs");
    if (!box) return;
    try {
      const res = await api("/api/m/netvapt/runs?limit=200");
      const all = arr(res?.runs);
      const pageSize = Math.max(1, netRunsLimit);
      const pageCount = Math.max(1, Math.ceil(all.length / pageSize));
      netRunsPage = Math.min(netRunsPage, pageCount - 1);
      const pageStart = netRunsPage * pageSize;
      const runs = all.slice(pageStart, pageStart + pageSize);
      if (!runs.length) {
        box.innerHTML = `<p class="muted">No runs yet. Start one above.</p>`;
        return;
      }
      box.innerHTML = `
        <div class="actions" id="netvapt-batch" style="margin:0 0 0.6rem;align-items:center">
          <button type="button" class="btn secondary small" id="netvapt-select-all">Select page</button>
          <button type="button" class="btn danger small" id="netvapt-delete-selected" disabled>Delete selected</button>
          <span class="muted" id="netvapt-selected-count"></span>
          <button type="button" class="btn secondary small" id="netvapt-prev"${netRunsPage === 0 ? " disabled" : ""}>← Prev</button>
          <span class="muted">Page ${netRunsPage + 1} / ${pageCount}</span>
          <button type="button" class="btn secondary small" id="netvapt-next"${netRunsPage >= pageCount - 1 ? " disabled" : ""}>Next →</button>
          <label class="muted" style="margin-left:auto">Show
            <select id="netvapt-run-limit">${[5, 10, 25, 50].map((n) => `<option value="${n}"${n === netRunsLimit ? " selected" : ""}>${n}</option>`).join("")}</select>
            · ${all.length} run(s)
          </label>
        </div>
        <table class="table netvapt-table">
        <thead><tr><th></th><th>Network</th><th>Interface</th><th>Status</th><th>Devices</th><th>Packets</th><th>Took</th><th>Started</th><th></th></tr></thead>
        <tbody>${runs.map((r) => {
          const target = netTargets(r.cidr);
          return `<tr>
          <td><input type="checkbox" class="net-run-check" data-run="${esc(r.id)}" data-status="${esc(r.status)}" aria-label="Select run ${esc(r.id)}" /></td>
          <td><a href="#/m/netvapt/${esc(r.id)}" title="${esc(target.items.join(", "))}">${esc(target.label)}</a>${target.count > 1 ? ` <span class="badge count" title="${esc(target.items.join(", "))}">${target.count} targets</span>` : ``}</td>
          <td class="mono">${esc(r.iface)}</td>
          <td>${netStatusBadge(r.status)}${r.engine && r.engine !== "netprobe" ? ` <span class="badge">${esc(r.engine)}</span>` : ``}${r.profile && r.profile !== "probe" ? ` <span class="badge">${esc(r.profile)}</span>` : ``}${r.routed ? ` <span class="badge">routed</span>` : ``}</td>
          <td title="${target.count > 1 ? `${r.host_count || 0} recorded of ${target.count} explicit targets` : ""}">${r.host_count || 0}${target.count > 1 ? ` / ${target.count}` : ""}${r.status === "done" && (r.host_count || 0) === 0 && r.engine && r.engine !== "netprobe" ? ` <span class="badge warn" title="The engine exited cleanly with zero hosts; check that the target network is current and reachable.">no hosts</span>` : ``}</td>
          <td title="${r.engine && r.engine !== "netprobe" ? "External engines do not report packet counts" : ""}">${netPackets(r)}</td>
          <td class="mono">${esc(netRunTook(r))}</td>
          <td class="muted"><time datetime="${esc(r.created_at)}" title="${esc(r.created_at)}">${esc(fmtTime(r.created_at))}</time></td>
          <td>${r.status === "queued" || r.status === "running" ? `<button class="btn ghost small" data-stop="${esc(r.id)}">Stop</button> ` : ``}<button class="btn ghost small" data-del="${esc(r.id)}">Delete</button></td>
        </tr>`;
        }).join("")}</tbody>
      </table>`;

      const countSelected = () => {
        const picked = [...box.querySelectorAll(".net-run-check:checked")];
        const counter = document.getElementById("netvapt-selected-count");
        if (counter) counter.textContent = picked.length ? `${picked.length} selected` : "";
        const batchBtn = document.getElementById("netvapt-delete-selected");
        if (batchBtn) batchBtn.disabled = picked.length === 0;
      };
      box.querySelectorAll(".net-run-check").forEach((check) => {
        check.addEventListener("change", countSelected);
      });
      document.getElementById("netvapt-select-all")?.addEventListener("click", () => {
        const checks = [...box.querySelectorAll(".net-run-check")];
        const target = !checks.every((check) => check.checked);
        checks.forEach((check) => { check.checked = target; });
        countSelected();
      });
      document.getElementById("netvapt-run-limit")?.addEventListener("change", (event) => {
        netRunsLimit = Number(event.target.value) || 10;
        netRunsPage = 0;
        renderNetRuns();
      });
      document.getElementById("netvapt-prev")?.addEventListener("click", () => {
        netRunsPage = Math.max(0, netRunsPage - 1);
        renderNetRuns();
      });
      document.getElementById("netvapt-next")?.addEventListener("click", () => {
        netRunsPage = Math.min(pageCount - 1, netRunsPage + 1);
        renderNetRuns();
      });

      const deleteRuns = async (ids) => {
        // Sequential, not parallel: a running run's delete kills the probe first,
        // and hammering the same module with parallel kills serves nobody.
        const failures = [];
        for (const id of ids) {
          const remove = () => api(`/api/m/netvapt/runs/${encodeURIComponent(id)}`, { method: "DELETE" });
          let message = "";
          try {
            await remove();
          } catch (err) {
            message = err.message || String(err);
            // The server answers 409 while the probe worker is still writing
            // rows. One short retry covers the watchdog's unwind.
            if (message.includes("still stopping")) {
              await new Promise((resolve) => setTimeout(resolve, 800));
              try {
                await remove();
                message = "";
              } catch (retryErr) {
                message = retryErr.message || String(retryErr);
              }
            }
          }
          if (message) failures.push(`${id.slice(0, 8)}: ${message}`);
        }
        if (failures.length) showToast(`Some runs could not be deleted — ${failures.join("; ")}`, "error");
        renderNetRuns();
      };

      box.querySelectorAll("button[data-stop]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            await api(`/api/m/netvapt/runs/${encodeURIComponent(btn.dataset.stop)}/stop`, { method: "POST" });
            renderNetRuns();
          } catch (err) {
            btn.disabled = false;
            showToast(err.message || String(err), "error");
          }
        });
      });

      box.querySelectorAll("button[data-del]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const ok = await uiConfirm("Delete this run?", "Removes the run and every device it recorded. A run still probing is stopped first.");
          if (!ok) return;
          await deleteRuns([btn.dataset.del]);
        });
      });

      document.getElementById("netvapt-delete-selected")?.addEventListener("click", async () => {
        const ids = [...box.querySelectorAll(".net-run-check:checked")].map((check) => check.dataset.run);
        if (!ids.length) return;
        const ok = await uiConfirm(`Delete ${ids.length} run(s)?`, "Removes each run and every device it recorded. Runs still probing are stopped first.");
        if (!ok) return;
        await deleteRuns(ids);
      });
    } catch (err) {
      box.innerHTML = `<p class="empty">${esc(err.message)}</p>`;
    }
  }

  async function renderEngagements() {
    app.innerHTML = `<section class="netvapt"><p class="muted">Loading VAPT engagements…</p></section>`;
    let engagements = [];
    let runs = [];
    try {
      const [engRes, runRes] = await Promise.all([
        api("/api/m/netvapt/engagements"),
        api("/api/m/netvapt/runs?limit=200"),
      ]);
      engagements = arr(engRes?.engagements);
      runs = arr(runRes?.runs);
    } catch (err) {
      app.innerHTML = `<section class="netvapt">
        <p class="empty">${esc(err.message)}</p>
        <a class="btn ghost" href="#/m/netvapt">Discovery runs</a></section>`;
      return;
    }

    const active = engagements.filter((eng) => eng.status === "open").length;
    const hypotheses = engagements.reduce((sum, eng) => sum + (eng.hypothesis_count || 0), 0);
    const confirmed = engagements.reduce((sum, eng) => sum + (eng.finding_count || 0), 0);
    const tokens = engagements.reduce((sum, eng) => sum + (eng.tokens_used || 0), 0);
    const inputTokens = engagements.reduce((sum, eng) => sum + (eng.input_tokens || 0), 0);
    const outputTokens = engagements.reduce((sum, eng) => sum + (eng.output_tokens || 0), 0);
    const contextTokens = engagements.reduce((sum, eng) => sum + (eng.context_tokens || 0), 0);
    const calls = engagements.reduce((sum, eng) => sum + (eng.assistant_calls || 0), 0);
    const cacheHits = engagements.reduce((sum, eng) => sum + (eng.cache_hits || 0), 0);
    const candidates = runs
      .filter((run) => !run.engagement_id && run.status === "done" &&
        (run.host_count || 0) > 0 && (run.profile || "probe") === "probe")
      .slice(0, 8);

    const engagementRows = engagements.map((eng) => `<tr>
      <td><a href="#/m/netvapt/engagements/${esc(eng.id)}">${esc(eng.name)}</a></td>
      <td class="mono netvapt-cidr" title="${esc(eng.cidr || "")}">${esc(eng.cidr || "—")}</td>
      <td>${netStatusBadge(eng.status)}</td>
      <td>${eng.hypothesis_count || 0}</td>
      <td>${eng.finding_count || 0}</td>
      <td class="muted netvapt-budget"><span>${eng.tokens_used || 0}/${eng.token_budget || 0}</span><span class="netvapt-budget-detail">in ${eng.input_tokens || 0} · out ${eng.output_tokens || 0} · ${eng.context_tokens || 0} ctx · ${eng.assistant_calls || 0} calls</span></td>
      <td class="muted netvapt-when">${esc(fmtTime(eng.created_at))}</td>
    </tr>`).join("");

    const candidateRows = candidates.map((run) => `<tr>
      <td class="mono">${esc(run.cidr)}</td>
      <td>${esc(run.profile || "probe")} <span class="badge count">${esc(run.engine || "netprobe")}</span></td>
      <td>${run.host_count || 0}</td>
      <td class="muted">${esc(fmtTime(run.created_at))}</td>
      <td><button type="button" class="btn small" data-create="${esc(run.id)}" data-cidr="${esc(run.cidr)}">Create engagement</button></td>
    </tr>`).join("");

    app.innerHTML = `
      <section class="netvapt" id="vapt-home">
        <header class="netvapt-head">
          <div class="netvapt-title">
            <h1>VAPT Assistant</h1>
            <span class="badge">Network VAPT</span>
          </div>
          <p>Discovery → scope → advanced recon → hypotheses. Evidence is compiled locally; tokens are spent only when a model is enabled.</p>
        </header>

        <div class="stats">
          <div class="stat-card"><div class="stat-num">${engagements.length}</div><div class="stat-label">engagements</div></div>
          <div class="stat-card"><div class="stat-num${active ? " run" : ""}">${active}</div><div class="stat-label">active</div></div>
          <div class="stat-card"><div class="stat-num">${hypotheses}</div><div class="stat-label">hypotheses</div></div>
          <div class="stat-card"><div class="stat-num">${confirmed}</div><div class="stat-label">confirmed findings</div></div>
        </div>
        <p class="muted" style="margin:-6px 0 18px">${tokens} tokens used (in ${inputTokens} / out ${outputTokens}) · ${contextTokens} context compiled · ${calls} assistant call(s) · ${cacheHits} cache hit(s) across ${engagements.length} engagement(s). Rules mode spends 0 tokens.</p>

        <ol class="vapt-steps">
          <li><strong>1</strong> Discover devices</li>
          <li><strong>2</strong> Set scope</li>
          <li><strong>3</strong> Advanced recon</li>
          <li><strong>4</strong> Review hypotheses</li>
        </ol>

        <div class="actions">
          <a class="btn primary" href="#/m/netvapt">Start a discovery scan</a>
          <span class="muted">Or create an engagement from a finished run below.</span>
        </div>

        <h2 class="netvapt-sub">Start from a discovery run</h2>
        ${candidates.length ? `<table class="table netvapt-table">
          <thead><tr><th>Network</th><th>Profile / engine</th><th>Devices</th><th>Finished</th><th></th></tr></thead>
          <tbody>${candidateRows}</tbody></table>` : `<p class="muted">No unlinked completed runs with devices. <a href="#/m/netvapt">Run a discovery scan</a> first.</p>`}

        <h2 class="netvapt-sub">Engagements (${engagements.length})</h2>
        ${engagements.length ? `<table class="table netvapt-table engagements-table">
          <thead><tr><th>Name</th><th>Network</th><th>Status</th><th>Hypotheses</th><th>Findings</th><th>Budget</th><th>Started</th></tr></thead>
          <tbody>${engagementRows}</tbody></table>` : `<p class="muted">No engagements yet.</p>`}
      </section>`;

    document.querySelectorAll("[data-create]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Creating…";
        try {
          const res = await api("/api/m/netvapt/engagements", {
            method: "POST",
            body: JSON.stringify({
              run_id: btn.dataset.create,
              name: btn.dataset.cidr,
              authorization: LAB_AUTHORIZATION,
            }),
          });
          location.hash = `#/m/netvapt/engagements/${res.id}`;
        } catch (err) {
          btn.disabled = false;
          btn.textContent = "Create engagement";
          showToast(err.message || String(err), "error");
        }
      });
    });
  }

  async function renderEngagement(id, options = {}) {
    if (engagementQueueTimer) {
      clearTimeout(engagementQueueTimer);
      engagementQueueTimer = null;
    }
    if (engagementAssessTimer) {
      clearTimeout(engagementAssessTimer);
      engagementAssessTimer = null;
    }
    const { preserveScroll = false, focusHypothesis = "" } = options;
    if (!preserveScroll) {
      app.innerHTML = `<section class="netvapt"><p class="muted">Loading engagement…</p></section>`;
    }
    let data;
    try {
      data = await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}`);
    } catch (err) {
      app.innerHTML = `<section class="netvapt">
        <p class="empty">${esc(err.message)}</p>
        <a class="btn ghost" href="#/m/netvapt">All runs</a></section>`;
      return;
    }
    const local = await api("/api/m/netvapt/local-attribution").catch(() => ({
      available: false,
      listeners: [],
    }));
    const eng = data.engagement || {};
    const hosts = arr(data.hosts);
    const hypotheses = arr(data.hypotheses);
    const nextProbe = data.next_probe;
    const graph = data.graph;
    const portCoverage = arr(data.port_coverage);
    const runs = arr(data.runs);
    const ledger = arr(data.assistant_runs);
    const findings = arr(data.findings);
    const checks = arr(data.checks);
    const audit = arr(data.audit);
    const scope = eng.scope || {};
    const scopeLine = scope.defaulted
      ? `the engagement network ${esc(eng.cidr || "")} (no scope recorded)`
      : [
        arr(scope.cidrs).map((cidr) => `<code>${esc(cidr)}</code>`).join(" "),
        arr(scope.hosts).map((host) => `<code>${esc(host)}</code>`).join(" "),
        arr(scope.excluded).length ? `excluded: ${arr(scope.excluded).map((host) => `<code>${esc(host)}</code>`).join(" ")}` : "",
      ].filter(Boolean).join(" · ");
    const diff = data.diff || {};
    const budget = data.budget || {};
    const total = Number(budget.token_budget) || 20000;
    const used = Number(budget.tokens_used) || 0;
    const inputTokens = Number(budget.input_tokens) || 0;
    const outputTokens = Number(budget.output_tokens) || 0;
    const contextTokens = Number(budget.context_tokens) || 0;
    const contextTotal = Number(budget.context_total) || 0;
    const calls = Number(budget.calls) || 0;
    const remaining = Number.isFinite(Number(budget.remaining)) ? Number(budget.remaining) : Math.max(0, total - used);
    const cacheHits = Number(budget.cache_hits) || 0;
    const pct = Math.min(100, Math.round((used / Math.max(1, total)) * 100));
    const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const sevClass = { critical: "bad", high: "bad", medium: "warn", low: "ok", info: "count" };
    const sorted = [...hypotheses].sort(
      (a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) ||
        String(a.host).localeCompare(String(b.host)),
    );
    const sortedFindings = [...findings].sort(
      (a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9),
    );
    const findingByHyp = new Map(findings.map((finding) => [finding.hypothesis_id, finding]));
    const hypothesisById = new Map(hypotheses.map((hypothesis) => [hypothesis.id, hypothesis]));
    const observationTitles = new Set([
      "Deep-discovered endpoint identified",
      "Dynamic endpoint identified",
      "Deep discovery found open endpoints",
    ]);
    const isObservation = (finding) =>
      finding.kind === "observation" ||
      (!finding.kind && (finding.severity === "info" || observationTitles.has(finding.title)));
    const actionableFindings = sortedFindings.filter((finding) => !isObservation(finding));
    const observations = sortedFindings.filter(isObservation);
    const endpointFor = (finding) => {
      if (finding.port) return `${finding.host}:${finding.port}/${finding.proto || "tcp"}`;
      const hypothesis = hypothesisById.get(finding.hypothesis_id);
      if (!hypothesis) return finding.host;
      if (!hypothesis.port) return hypothesis.host;
      return `${hypothesis.host}:${hypothesis.port}/${hypothesis.proto || "tcp"}`;
    };
    const serviceFor = (finding) => {
      if (finding.service) return finding.service;
      const hypothesis = hypothesisById.get(finding.hypothesis_id);
      return hypothesis?.service || "";
    };
    const unidentified = portCoverage.filter((row) =>
      /^(tcp|udp)\/unknown$/.test(String(row.service || "")) || !row.service,
    );
    const probeByEndpoint = new Map();
    for (const hypothesis of hypotheses) {
      if (hypothesis.check_id !== "unidentified-probe" || !hypothesis.port) continue;
      let parsed = {};
      try { parsed = JSON.parse(hypothesis.check_result || "{}") || {}; } catch { parsed = {}; }
      const key = `${hypothesis.host}:${hypothesis.port}/${hypothesis.proto || "tcp"}`;
      probeByEndpoint.set(key, parsed);
    }
    const assessmentRows = hosts.map((host) => {
      const hostHypotheses = hypotheses.filter((hypothesis) => hypothesis.host === host.ip);
      const high = hostHypotheses.filter((hypothesis) => hypothesis.severity === "critical" || hypothesis.severity === "high").length;
      const medium = hostHypotheses.filter((hypothesis) => hypothesis.severity === "medium").length;
      const low = hostHypotheses.length - high - medium;
      const hostFindings = findings.filter(
        (finding) => finding.host === host.ip && !isObservation(finding),
      ).length;
      return `<tr>
        <td><input type="checkbox" class="assess-host" value="${esc(host.ip)}" aria-label="Run checks for ${esc(host.ip)}" /></td>
        <td class="mono">${esc(host.ip)} <span class="badge" data-assess-status="${esc(host.ip)}" hidden></span></td>
        <td>${esc(host.device_type || "unknown")} <span class="badge count" title="Evidence strength for the device role">${esc(host.device_confidence || "low")}</span>${host.possible_honeypot ? ` <span class="badge bad" title="${esc(arr(host.signals).join(" · "))}">⚠</span>` : ""}</td>
        <td>${host.firewall ? `<span class="badge warn">${esc(host.firewall)} (${host.filtered_ports || 0})</span>` : `<span class="muted">none</span>`}</td>
        <td>${arr(host.services).length}</td>
        <td>${high}</td>
        <td>${medium}</td>
        <td>${low}</td>
        <td>${hostFindings}</td>
        <td>${arr(host.risks).map((risk) => `<span class="badge warn">${esc(risk)}</span>`).join(" ") || "—"}</td>
      </tr>`;
    }).join("");
    const auth = String(eng.authorization || "").trim();
    // Lab mode: the operator runs this only on the test network, so the form no
    // longer asks for a second authorization. The server guard remains.
    const checksEnabled = auth.length > 0;

    const identityBadge = (host) => {
      const signals = arr(host.signals);
      const identity = arr(host.identity);
      const score = Number(host.honeypot_score || 0);
      const warningTitle = `${signals.join(" · ") || "contradictory evidence"} · score ${score}`;
      const warning = host.possible_honeypot
        ? ` <span class="badge bad" title="${esc(warningTitle)}">⚠ possible honeypot</span>`
        : "";
      const facts = [...identity, ...signals];
      const signalLine = facts.length
        ? `<div class="muted netvapt-signals">${facts.map(esc).join(" · ")}</div>`
        : "";
      const cohort = host.cohort;
      const cohortLine = cohort
        ? `<div class="muted netvapt-signals" title="${esc(`Members: ${arr(cohort.members).join(", ")} · Shared: ${arr(cohort.shared).join(", ")}`)}">Cohort of ${esc(String(cohort.size))}${arr(cohort.outliers).length ? ` · outlier: ${esc(arr(cohort.outliers).join(" · "))}` : ""}</div>`
        : "";
      return `<div class="netvapt-identity"><span class="badge count" title="Role from names, vendor OUI, OS hint and services">${esc(host.device_type || "unknown")} · ${esc(host.device_confidence || "low")}</span>${warning}${signalLine}${cohortLine}</div>`;
    };
    const hostRows = hosts.map((h) => `<tr class="${h.excluded ? "excluded" : ""}">
      <td class="mono">${esc(h.ip)}${identityBadge(h)}</td>
      <td>${esc(arr(h.names).join(", ") || "—")}${h.device_type === "mobile" ? ` <span class="badge warn">mobile</span>` : ""}</td>
      <td>${esc(h.os || "—")}</td>
      <td title="${esc(arr(h.services).map((s) => [s.port, s.service, s.product, s.version, s.extrainfo, arr(s.cpe).join(", "), s.tunnel, s.method].filter(Boolean).join(" ")).join("\n"))}">${arr(h.services).map((s) => `${s.port}${s.service ? `/${esc(s.service)}` : ""}${s.product ? ` · ${esc(s.product)}` : ""}${s.version ? ` ${esc(s.version)}` : ""}`).join(", ") || "—"}${arr(h.services).filter((s) => s.method !== "probed").length ? ` <span class="badge count" title="Service names from nmap's port table or an older run, not a probe">catalog ${arr(h.services).filter((s) => s.method !== "probed").length}</span>` : ""}</td>
      <td>${h.firewall ? `<span class="badge warn" title="${h.filtered_ports} filtered port(s)">${esc(h.firewall)}</span> ` : ""}${arr(h.risks).map((r) => `<span class="badge warn">${esc(r)}</span>`).join(" ")}</td>
      <td>${h.excluded ? `<span class="badge count">excluded</span>` : `<span class="badge ok">in scope</span>`}</td>
      <td>${h.hypothesis_count || 0}</td>
    </tr>`).join("");
    const coverageRows = portCoverage.map((row) => {
      const tone = row.status === "confirmed" ? "bad" : row.status === "tested" ? "ok" : "warn";
      const owners = [...new Set(
        arr(local.listeners)
          .filter((listener) => Number(listener.port) === Number(row.port))
          .map((listener) => listener.process)
          .filter(Boolean),
      )].join(", ");
      return `<tr>
        <td class="mono">${esc(row.ip)}</td>
        <td>${esc(String(row.port))}</td>
        <td>${esc(row.proto || "tcp")}</td>
        <td>${esc(row.service || "—")}</td>
        <td>${esc(owners || "—")}</td>
        <td>${esc(String(row.safe))}</td>
        <td>${esc(String(row.safe_ran))}</td>
        <td>${esc(String(row.confirmed))}</td>
        <td>${esc(String(row.opaque))}</td>
        <td>${esc(String(row.manual))}</td>
        <td><span class="badge ${tone}">${esc(row.status)}</span></td>
      </tr>`;
    }).join("");

    const cardFor = (h) => {
      const status = h.status || "proposed";
      const finding = findingByHyp.get(h.id);
      const findingBadge = finding && !isObservation(finding)
        ? `<span class="badge bad">finding · ${esc(finding.severity)}</span>`
        : finding
          ? `<span class="badge count">observation</span>`
          : "";
      let parsed = {};
      try { parsed = JSON.parse(h.check_result || "{}") || {}; } catch { parsed = {}; }
      const checkStatus = h.check_status || "none";
      const versionLead = h.check_class === "version";
      const runnable = Boolean(h.check_id) && h.check_class === "safe";
      const canRun = runnable && checksEnabled && checkStatus !== "running";
      const runLabel = checkStatus === "running"
        ? "Running…"
        : checkStatus === "done" ? "Re-run safe check" : "Run safe check";
      const runButton = runnable
        ? `<button type="button" class="btn small" data-run="${esc(h.id)}"${canRun ? "" : " disabled"} title="${checksEnabled ? "Run the read-only check" : "Record authorization before running checks"}">${runLabel}</button>`
        : "";
      const verdict = parsed.verdict || "";
      const detailBits = parsed.details && typeof parsed.details === "object"
        ? Object.entries(parsed.details)
          .filter(([, value]) => String(value || "").trim())
          .map(([key, value]) => `<span class="badge count">${esc(key.replace(/_/g, " "))}: ${esc(value)}</span>`)
          .join(" ")
        : "";
      const resultHtml = checkStatus === "done" && verdict
        ? `<div class="vapt-check-result">
            <span class="badge ${verdict === "confirmed" ? "bad" : verdict === "negative" ? "ok" : "count"}">${esc(verdict)}</span>
            ${esc(parsed.summary || "")}
            ${detailBits ? `<div class="vapt-check-details">${detailBits}</div>` : ""}
            ${parsed.evidence ? `<details><summary>Evidence</summary><pre>${esc(parsed.evidence)}</pre></details>` : ""}
          </div>`
        : checkStatus === "error"
          ? `<div class="vapt-check-result"><span class="badge bad">error</span> ${esc(parsed.error || "the check failed")}</div>`
          : "";
      const actions = status === "proposed"
        ? `<button type="button" class="btn small" data-hyp="${esc(h.id)}" data-status="confirmed">Confirm</button>
           <button type="button" class="btn secondary small" data-hyp="${esc(h.id)}" data-status="dismissed">Dismiss</button>`
        : `<span class="badge ${status === "confirmed" ? "ok" : "count"}">${esc(status)}</span>
           <button type="button" class="btn ghost small" data-hyp="${esc(h.id)}" data-status="proposed">Reopen</button>`;
      return `<article class="vapt-hypothesis" data-status="${esc(status)}" data-hyp-card="${esc(h.id)}">
        <header>
          <span class="badge ${sevClass[h.severity] || "count"}">${esc(h.severity || "info")}</span>
          <strong>${esc(h.claim)}</strong>
          <span class="badge count">${esc(h.confidence || "medium")}</span>
          ${runnable ? `<span class="badge count">safe</span>` : ""}
          ${versionLead ? `<span class="badge warn">version lead</span>` : ""}
          ${findingBadge}
        </header>
        <p class="muted">${esc(h.rationale)}</p>
        <code>${esc(h.check_action)}</code>
        ${resultHtml}
        <div class="actions"><span class="badge count">${esc(h.host)}</span>${runButton}${actions}</div>
      </article>`;
    };

    const hostByIp = new Map(hosts.map((host) => [host.ip, host]));
    const hostGroups = new Map();
    for (const hypothesis of sorted) {
      const host = hypothesis.host || "unknown";
      if (!hostGroups.has(host)) {
        hostGroups.set(host, { host, items: [], ports: new Map() });
      }
      const hostGroup = hostGroups.get(host);
      hostGroup.items.push(hypothesis);
      const port = Number(hypothesis.port) || 0;
      if (!hostGroup.ports.has(port)) {
        hostGroup.ports.set(port, { port, items: [], services: new Set() });
      }
      const portGroup = hostGroup.ports.get(port);
      portGroup.items.push(hypothesis);
      if (hypothesis.service) portGroup.services.add(hypothesis.service);
    }
    const ipOrder = (ip) => String(ip).split(".").map((part) => Number(part) || 0);
    const compareIp = (left, right) => {
      const a = ipOrder(left);
      const b = ipOrder(right);
      for (let i = 0; i < 4; i += 1) {
        if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
      }
      return String(left).localeCompare(String(right));
    };
    const priorHosts = new Set([...app.querySelectorAll(".vapt-host-group")].map((el) => el.dataset.host));
    const priorOpenHosts = new Set([...app.querySelectorAll(".vapt-host-group[open]")].map((el) => el.dataset.host));
    const priorPorts = new Set([...app.querySelectorAll(".vapt-port-group")].map((el) => `${el.dataset.host}|${el.dataset.port}`));
    const priorOpenPorts = new Set([...app.querySelectorAll(".vapt-port-group[open]")].map((el) => `${el.dataset.host}|${el.dataset.port}`));
    const soleHost = hostGroups.size === 1;
    const groupedCards = [...hostGroups.values()]
      .sort((left, right) => compareIp(left.host, right.host))
      .map((hostGroup) => {
        const meta = hostByIp.get(hostGroup.host);
        const checked = hostGroup.items.filter((h) => h.check_status === "done").length;
        const names = arr(meta?.names).join(", ");
        const focusHost = Boolean(focusHypothesis) && hostGroup.items.some((h) => h.id === focusHypothesis);
        const hostOpen = focusHost || (priorHosts.has(hostGroup.host)
          ? priorOpenHosts.has(hostGroup.host)
          : soleHost);
        const portCards = [...hostGroup.ports.values()]
          .sort((left, right) => left.port - right.port)
          .map((portGroup) => {
            const key = `${hostGroup.host}|${portGroup.port}`;
            const portChecked = portGroup.items.filter((h) => h.check_status === "done").length;
            const services = [...portGroup.services].join(", ");
            const focusPort = Boolean(focusHypothesis) && portGroup.items.some((h) => h.id === focusHypothesis);
            const portOpen = focusPort || (priorPorts.has(key) ? priorOpenPorts.has(key) : true);
            return `<details class="vapt-port-group" data-host="${esc(hostGroup.host)}" data-port="${esc(portGroup.port)}"${portOpen ? " open" : ""}>
              <summary>
                <strong>${portGroup.port ? `Port ${esc(portGroup.port)}` : "Host-level"}</strong>
                ${services ? `<span class="badge count">${esc(services)}</span>` : ""}
                <span class="muted">${portGroup.items.length} hypothesis${portGroup.items.length === 1 ? "" : "es"} · ${portChecked}/${portGroup.items.length} checked</span>
              </summary>
              ${portGroup.items.map(cardFor).join("")}
            </details>`;
          })
          .join("");
        return `<details class="vapt-host-group" data-host="${esc(hostGroup.host)}"${hostOpen ? " open" : ""}>
          <summary>
            <strong>${esc(hostGroup.host)}</strong>
            ${names ? `<span class="badge count">${esc(names)}</span>` : ""}
            ${meta?.device_type ? `<span class="badge">${esc(meta.device_type)}</span>` : ""}
            <span class="muted">${hostGroup.items.length} hypothesis${hostGroup.items.length === 1 ? "" : "es"} · ${hostGroup.ports.size} port${hostGroup.ports.size === 1 ? "" : "s"} · ${checked}/${hostGroup.items.length} checked</span>
          </summary>
          ${portCards}
        </details>`;
      })
      .join("");

    const runLinks = runs.map((r) => `<a class="btn ghost small" href="#/m/netvapt/${esc(r.id)}">${esc(r.profile)} · ${esc(r.engine)} · ${esc(r.status)}</a>`).join(" ");
    const ledgerRows = ledger.map((row) => `<tr>
      <td>${esc(row.purpose || "analyze")}</td>
      <td>${esc(row.model)}</td>
      <td>${row.input_tokens || 0}</td>
      <td>${row.output_tokens || 0}</td>
      <td>${row.context_tokens || 0}</td>
      <td>${row.cache_hits || 0}</td>
      <td>${esc(row.note)}</td>
      <td class="muted">${esc(fmtTime(row.created_at))}</td>
    </tr>`).join("");
    const findingCards = actionableFindings.map((finding) => {
      const status = finding.status || "open";
      const hypothesis = hypothesisById.get(finding.hypothesis_id);
      const service = serviceFor(finding);
      return `<article class="vapt-finding" data-status="${esc(status)}">
        <header>
          <span class="badge ${sevClass[finding.severity] || "count"}">${esc(finding.severity)}</span>
          <strong>${esc(finding.title)}</strong>
          <span class="badge count">${esc(endpointFor(finding))}</span>
          ${service ? `<span class="badge count">${esc(service)}</span>` : ""}
          <span class="badge ${status === "resolved" ? "ok" : "bad"}">${esc(status)}</span>
        </header>
        <p class="muted">
          ${finding.check_id ? `Check: <code>${esc(finding.check_id)}</code> · ` : ""}
          ${finding.confidence ? `Confidence: ${esc(finding.confidence)} · ` : ""}
          ${hypothesis?.check_status ? `Status: ${esc(hypothesis.check_status)}` : ""}
        </p>
        ${finding.summary ? `<p>${esc(finding.summary)}</p>` : ""}
        ${finding.remediation ? `<p><strong>Fix:</strong> ${esc(finding.remediation)}</p>` : ""}
        <details>
          <summary class="muted">Show raw evidence</summary>
          <pre>${esc(finding.evidence)}</pre>
        </details>
        <div class="actions">
          <button type="button" class="btn small" data-retest="${esc(finding.id)}">Retest</button>
          ${status === "open"
            ? `<button type="button" class="btn secondary small" data-finding-status="${esc(finding.id)}" data-status="resolved">Resolve</button>`
            : `<button type="button" class="btn ghost small" data-finding-status="${esc(finding.id)}" data-status="open">Reopen</button>`}
        </div>
      </article>`;
    }).join("");

    const observationGroups = new Map();
    for (const observation of observations) {
      const group = observationGroups.get(observation.title) || [];
      group.push(observation);
      observationGroups.set(observation.title, group);
    }
    const observationCards = [...observationGroups.entries()].map(([title, rows]) => {
      const endpoints = [...new Set(rows.map(endpointFor))];
      return `<details class="vapt-observation">
        <summary><strong>${esc(title)}</strong> <span class="badge count">${rows.length}</span></summary>
        <ul>${endpoints.map((endpoint) => `<li class="mono">${esc(endpoint)}</li>`).join("")}</ul>
      </details>`;
    }).join("");

    const localByPort = new Map();
    for (const listener of arr(local.listeners)) {
      const port = Number(listener.port);
      const bucket = localByPort.get(port) || [];
      bucket.push(listener);
      localByPort.set(port, bucket);
    }
    const localRisk = (port, process) => {
      const name = String(process || "").toLowerCase();
      if (name.includes("action1")) {
        return "Remote management agent exposed — restrict to the management network and verify the installed version.";
      }
      if (name.includes("vmware-authd")) {
        return "VMware management plane exposed — restrict 902/912 to administrators.";
      }
      if (name.includes("spotify")) {
        return "Local app listener — low risk unless the LAN is untrusted.";
      }
      if (port === 5040) {
        return "CDPSvc nearby sharing — disable it if the host does not use cross-device features.";
      }
      if (port === 445) {
        return "SMB — see the SMB findings; restrict 445 to the file-sharing subnet.";
      }
      if (port === 135) {
        return "Windows RPC endpoint mapper — expected, but restrict it at the firewall.";
      }
      if (["lsass", "wininit", "spoolsv", "services", "svchost"].some((n) => name.includes(n))) {
        return "Windows RPC/service endpoint — normal, but verify the firewall scope.";
      }
      return "Local listener — verify the owner and business need.";
    };
    const localAttributionRows = [...localByPort.keys()]
      .filter((port) => portCoverage.some((row) => Number(row.port) === port))
      .sort((a, b) => a - b)
      .map((port) => {
        const listeners = localByPort.get(port) || [];
        const first = listeners[0] || {};
        const addresses = [...new Set(listeners.map((listener) => listener.address).filter(Boolean))].join(", ");
        return `<tr>
          <td class="mono">${esc(String(port))}</td>
          <td>${esc(first.process || "unknown")}</td>
          <td class="mono">${esc(String(first.pid || ""))}</td>
          <td class="mono">${esc(addresses)}</td>
          <td>${esc(localRisk(port, first.process))}</td>
          <td class="muted">${esc(first.path || "")}</td>
        </tr>`;
      })
      .join("");

    const unidentifiedRows = unidentified.map((row) => {
      const endpoint = `${row.ip}:${row.port}/${row.proto || "tcp"}`;
      const probe = probeByEndpoint.get(endpoint) || {};
      const lastProbe = probe.summary || (row.safe_ran ? "Probe completed without a protocol response." : "Not probed yet.");
      const nextAction = probe.verdict === "confirmed"
        ? "Review the identified protocol."
        : "Owner confirmation or a credentialed probe.";
      const owners = [...new Set(
        (localByPort.get(Number(row.port)) || [])
          .map((listener) => listener.process)
          .filter(Boolean),
      )].join(", ");
      return `<tr>
        <td class="mono">${esc(endpoint)}</td>
        <td>${esc(row.service || "unknown")}</td>
        <td>${esc(owners || "—")}</td>
        <td>${esc(String(row.safe_ran))}/${esc(String(row.safe))}</td>
        <td>${esc(lastProbe)}</td>
        <td>${esc(nextAction)}</td>
        <td><span class="badge warn">unresolved — not clean</span></td>
      </tr>`;
    }).join("");
    const checkRows = checks.map((check) => `<tr>
      <td class="muted">${esc(fmtTime(check.started_at))}</td>
      <td><code>${esc(check.action)}</code></td>
      <td>${esc(check.status)}</td>
      <td class="mono">${esc(check.host)}</td>
      <td class="muted">${esc(check.command || check.error)}</td>
      <td>${esc(check.actor || "operator")}</td>
    </tr>`).join("");
    const auditRows = audit.map((event) => `<tr>
      <td class="muted">${esc(fmtTime(event.created_at))}</td>
      <td><code>${esc(event.kind)}</code></td>
      <td>${esc(event.actor || "operator")}</td>
      <td class="muted">${esc(JSON.stringify(event.detail || {}))}</td>
    </tr>`).join("");
    const diffChip = (text) => `<span class="tag">${esc(text)}</span>`;
    const diffHtml = diff.available
      ? `<p class="muted">Comparing <strong>${esc(diff.head.profile)}</strong> (${esc(fmtTime(diff.head.created_at))}) with <strong>${esc(diff.base.profile)}</strong> (${esc(fmtTime(diff.base.created_at))}).</p>
        <div class="vapt-diff">
          <div><strong>Hosts added (${arr(diff.hosts_added).length})</strong><div>${arr(diff.hosts_added).map(diffChip).join(" ") || "—"}</div></div>
          <div><strong>Hosts removed (${arr(diff.hosts_removed).length})</strong><div>${arr(diff.hosts_removed).map(diffChip).join(" ") || "—"}</div></div>
          <div><strong>Ports added (${arr(diff.ports_added).length})</strong><div>${arr(diff.ports_added).map((p) => diffChip(`${p.host}:${p.port}${p.service ? ` ${p.service}` : ""}`)).join(" ") || "—"}</div></div>
          <div><strong>Ports removed (${arr(diff.ports_removed).length})</strong><div>${arr(diff.ports_removed).map((p) => diffChip(`${p.host}:${p.port}${p.service ? ` ${p.service}` : ""}`)).join(" ") || "—"}</div></div>
        </div>`
      : `<p class="muted">${esc(diff.note || "No comparison available yet.")}</p>`;

    const previousScroll = window.scrollY;
    const anchorCard = focusHypothesis
      ? [...document.querySelectorAll("[data-hyp-card]")].find((el) => el.dataset.hypCard === focusHypothesis)
      : null;
    const anchorTop = anchorCard ? anchorCard.getBoundingClientRect().top : null;

    const tabs = [
      ["overview", "Overview", hosts.length],
      ["findings", "Findings", actionableFindings.length],
      ["assessment", "Assessment", hosts.length],
      ["hypotheses", "Hypotheses", hypotheses.length],
      ["activity", "Activity", checks.length + ledger.length],
    ];
    // A run that just finished names the card it touched; open that section so
    // the scroll restore has something visible to land on.
    const activeTab = focusHypothesis ? "hypotheses" : (engagementTabs.get(id) || "overview");
    engagementTabs.set(id, activeTab);
    const tabButtons = tabs
      .map(([key, label, count]) => `<button type="button" class="vapt-tab${activeTab === key ? " active" : ""}" data-vapt-tab="${key}" role="tab" aria-selected="${activeTab === key}" aria-controls="vapt-panel-${key}">${label}<span class="badge count">${count}</span></button>`)
      .join("");
    const panelHidden = (key) => (activeTab === key ? "" : " hidden");

    app.innerHTML = `
      <section class="netvapt" id="vapt-engagement">
        <p><a class="btn secondary" href="#/m/netvapt/engagements">← VAPT Assistant</a></p>
        <header class="netvapt-head">
          <div class="netvapt-title">
            <h1>${esc(eng.name || id)}</h1>
            <span class="badge">VAPT engagement</span>
            ${netStatusBadge(eng.status)}
          </div>
          <p class="muted">${esc(eng.cidr || "")} · ${esc(eng.iface || "")} · ${runs.length} linked run(s) · authorization: ${esc(eng.authorization || "not recorded")} · opened ${esc(fmtTime(eng.created_at))}</p>
          <p class="muted">Scope: ${scopeLine || "—"} · <a href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/audit.csv" class="muted">download audit trail (CSV)</a></p>
          <form class="vapt-auth-form" id="eng-auth-form">
            <label>Authorization
              <input type="text" id="eng-auth-text" value="${esc(eng.authorization || "")}" placeholder="Written authorization for this engagement" />
            </label>
            <label>Authorized by
              <input type="text" id="eng-auth-actor" placeholder="operator" />
            </label>
            <label>Scope (JSON, or a scope file — ! lines are excluded)
              <textarea id="eng-scope-text" rows="3" spellcheck="false">${scope.defaulted ? "" : esc(JSON.stringify({ cidrs: arr(scope.cidrs), hosts: arr(scope.hosts), excluded: arr(scope.excluded) }, null, 2))}</textarea>
            </label>
            <button type="submit" class="btn small">Record authorization and scope</button>
            <span class="muted" id="eng-auth-status"></span>
          </form>
        </header>

        <div class="vapt-budget">
          <div class="vapt-budget-top">
            <span class="vapt-budget-amount"><strong>${fmtNum(used)}</strong> <span class="muted">of ${fmtNum(total)} tokens</span></span>
            <span class="badge ${pct >= 90 ? "bad" : pct > 0 ? "count" : "ok"}">${pct}% used</span>
            <span class="badge count">${esc(budget.mode || "rules")} mode</span>
            <span class="muted">${fmtNum(remaining)} remaining</span>
          </div>
          ${used > 0 ? `<div class="progress vapt-budget-bar" role="progressbar" aria-label="Token budget used" aria-valuemin="0" aria-valuemax="${total}" aria-valuenow="${used}"><i style="width:${pct}%"></i></div>` : ""}
          <dl class="vapt-budget-stats">
            <div><dt>Input</dt><dd>${fmtNum(inputTokens)}</dd></div>
            <div><dt>Output</dt><dd>${fmtNum(outputTokens)}</dd></div>
            <div><dt>Analyze runs</dt><dd title="Ledger entries for analyze passes; rules runs make no model call.">${fmtNum(calls)}</dd></div>
            <div><dt>Template cache hits</dt><dd title="Reused local hypothesis templates, not model prompt-cache hits.">${fmtNum(cacheHits)}</dd></div>
            <div><dt>Context compiled</dt><dd title="Freshly compiled now; sum across recorded analyze runs: ${fmtNum(contextTotal)}">${fmtNum(contextTokens)} est.</dd></div>
          </dl>
          ${used === 0 ? `<p class="vapt-budget-note">Rules mode compiles the evidence locally and makes no model calls, so the budget stays at 0. Enable a model to spend tokens.</p>` : ""}
        </div>

        <div class="actions">
          <button type="button" class="btn" id="eng-refresh" title="Recompile hypotheses from the linked runs. This does not scan the network or execute checks.">Recompile hypotheses</button>
          <button type="button" class="btn secondary" id="eng-assess" title="Dismiss hypotheses the evidence no longer supports, then run every safe unchecked check and record confirmations as findings.">Assess automatically</button>
          <button type="button" class="btn ghost small" id="eng-deep-assess" title="Full TCP 1–65535 plus top-100 UDP discovery, then the safe chain. Slower; rate-limited.">Deep assess</button>
          <span class="muted" id="eng-assess-status"></span>
          <span class="muted" id="eng-queue-status">Preparing safe checks…</span>
          <button type="button" class="btn ghost small" id="eng-queue-stop" hidden>Stop after current</button>
          <a class="btn secondary" href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/report?mode=findings" title="Scope, identified ports and confirmed findings only">Report: findings</a>
          <a class="btn ghost small" href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/report?mode=full" title="Scope, inventory, findings, coverage, test cases and check audit">Report: findings + tests</a>
          <a class="btn ghost small" href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/report?mode=tests" title="Scope, inventory, coverage, test cases and check audit; no findings section">Report: test cases</a>
          <a class="btn ghost small" href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/summary">Export JSON summary</a>
          <a class="btn ghost small" href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/summary.csv">Export CSV</a>
          ${runLinks}
          <a class="btn ghost small" href="#/m/netvapt">Discovery runs</a>
        </div>

        <nav class="vapt-tabs" role="tablist" aria-label="Engagement sections">${tabButtons}</nav>

        <div class="vapt-panel" id="vapt-panel-overview" data-vapt-panel="overview" role="tabpanel"${panelHidden("overview")}>
          <h2 class="netvapt-sub">Devices (${hosts.length})</h2>
          <p class="muted">Role comes from names, vendor OUI, OS hint and services. The confidence badge says how strong that evidence is; a ⚠ lists contradictions worth manual verification (possible honeypot or emulator).</p>
          ${hosts.length ? `<table class="table netvapt-table">
            <thead><tr><th>Address</th><th>Names</th><th>OS</th><th>Open services</th><th>Risks</th><th>Scope</th><th>Hypotheses</th></tr></thead>
            <tbody>${hostRows}</tbody></table>` : `<p class="muted">No evidence linked yet. Open the discovery run and start an advanced recon into this engagement.</p>`}

          <h2 class="netvapt-sub">Changes since previous run</h2>
          ${diffHtml}
        </div>

        <div class="vapt-panel" id="vapt-panel-findings" data-vapt-panel="findings" role="tabpanel"${panelHidden("findings")}>
          <h2 class="netvapt-sub">Findings (${actionableFindings.length})</h2>
          <p class="muted">${actionableFindings.length} actionable · ${observations.length} observations · ${unidentified.length} unidentified services · ${portCoverage.length} endpoints covered</p>
          ${findingCards || `<p class="muted">No actionable findings yet. Observations and unresolved services are below.</p>`}
          <h3 class="netvapt-sub">Observations (${observations.length})</h3>
          <p class="muted">Open services, dynamic endpoints and discovery results. These are evidence, not vulnerabilities.</p>
          ${observationCards || `<p class="muted">No observations.</p>`}
          <h3 class="netvapt-sub">Unidentified services (${unidentified.length})</h3>
          <p class="muted">These ports answered but no service name is proven. They are unresolved, not clean.</p>
          <table class="table netvapt-table">
            <thead><tr><th>Endpoint</th><th>Service</th><th>Local owner</th><th>Safe checks</th><th>Last probe</th><th>Next</th><th>State</th></tr></thead>
            <tbody>${unidentifiedRows || `<tr><td colspan="7" class="muted">Every discovered service has a name.</td></tr>`}</tbody>
          </table>

          <h3 class="netvapt-sub">Local process attribution</h3>
          <p class="muted">Read-only listener ownership on this Windows host. This explains local ports; it is context, not a remote finding.</p>
          ${local.available === false
            ? `<p class="muted">${esc(local.error || "Local attribution is unavailable.")}</p>`
            : `<table class="table netvapt-table">
                <thead><tr><th>Port</th><th>Process</th><th>PID</th><th>Address(es)</th><th>Exposure</th><th>Path</th></tr></thead>
                <tbody>${localAttributionRows || `<tr><td colspan="6" class="muted">No local listeners match these ports.</td></tr>`}</tbody>
              </table>`}
        </div>

        <div class="vapt-panel" id="vapt-panel-assessment" data-vapt-panel="assessment" role="tabpanel"${panelHidden("assessment")}>
          <h2 class="netvapt-sub">Assessment <button type="button" class="btn ghost small" id="eng-select-hosts">Select all</button> <button type="button" class="btn ghost small" id="eng-retry-failed" disabled>Retry failed</button> <span class="muted" id="eng-selection-count">0 of ${hosts.length} selected</span></h2>
          <p class="muted">Tick devices to run their unchecked safe checks automatically.</p>
          <table class="table netvapt-table">
            <thead><tr><th>Run</th><th>Device</th><th>Type</th><th>Firewall</th><th>Open</th><th>High+</th><th>Medium</th><th>Low/Info</th><th>Findings</th><th>Risks</th></tr></thead>
            <tbody>${assessmentRows || `<tr><td colspan="10" class="muted">No devices yet.</td></tr>`}</tbody>
          </table>

          <h3 class="netvapt-sub">Per-port coverage</h3>
          <p class="muted">Every open port gets a safe check. <strong>Opaque</strong> means the service exists but the anonymous probe could not obtain evidence; <strong>untested</strong> means no safe check exists yet.</p>
          <table class="table netvapt-table">
            <thead><tr><th>Host</th><th>Port</th><th>Proto</th><th>Service</th><th>Local owner</th><th>Safe</th><th>Ran</th><th>Confirmed</th><th>Opaque</th><th>Manual</th><th>Status</th></tr></thead>
            <tbody>${coverageRows || `<tr><td colspan="11" class="muted">No open services.</td></tr>`}</tbody>
          </table>
        </div>

        <div class="vapt-panel" id="vapt-panel-hypotheses" data-vapt-panel="hypotheses" role="tabpanel"${panelHidden("hypotheses")}>
          <h2 class="netvapt-sub">Hypotheses (${hypotheses.length})</h2>
          <p class="muted">Grouped by device; expand a device to see the hypotheses for each open port. “Recompile hypotheses” rebuilds these from linked run evidence; it does not rescan or run checks.</p>
          ${graph ? `<p class="muted">Graph: ${esc(String(graph.facts))} facts · ${esc(String(graph.tests))} tests · ${esc(String(graph.terminal))} terminal · ${esc(String(graph.runnable))} runnable${graph.stop_reason ? ` · stop: ${esc(graph.stop_reason)}` : ""}</p>` : ""}
          ${nextProbe ? `<div class="vapt-next-probe"><strong>Next probe</strong> ${esc(nextProbe.host)}:${esc(String(nextProbe.port))} — ${esc(nextProbe.claim)}<div class="muted">Why: ${esc(nextProbe.reason)}. ${esc(nextProbe.check_action)}</div></div>` : ""}
          <details class="collapsible">
            <summary>Intel lookup (NVD, KEV, EPSS)</summary>
            <p class="muted">Look up a CPE 2.3 name or CVE id. This is a keyed lookup, not a crawl; results are leads with source and fetch time and never change a hypothesis.</p>
            <div style="display:flex;gap:.5rem;align-items:center;margin:.4rem 0">
              <input id="vapt-intel-key" style="flex:1;min-width:0" placeholder="cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:* or CVE-2024-12345" />
              <button type="button" class="btn small" id="vapt-intel-go">Look up</button>
            </div>
            <div id="vapt-intel-result"></div>
          </details>
          ${groupedCards || `<p class="muted">No hypotheses yet. Recompile once the linked run has hosts.</p>`}
        </div>

        <div class="vapt-panel" id="vapt-panel-activity" data-vapt-panel="activity" role="tabpanel"${panelHidden("activity")}>
          <details class="collapsible">
            <summary>Check audit (${checks.length})</summary>
            ${checkRows ? `<table class="table netvapt-table"><thead><tr><th>When</th><th>Action</th><th>Status</th><th>Host</th><th>Command / error</th><th>Authorized by</th></tr></thead><tbody>${checkRows}</tbody></table>` : `<p class="muted">No checks executed.</p>`}
          </details>

          <details class="collapsible">
            <summary>Audit trail (${audit.length})</summary>
            ${auditRows ? `<table class="table netvapt-table"><thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Detail</th></tr></thead><tbody>${auditRows}</tbody></table>` : `<p class="muted">No audit events recorded.</p>`}
            <p class="muted"><a href="/api/m/netvapt/engagements/${encodeURIComponent(id)}/audit.csv">Download audit trail (CSV)</a></p>
          </details>

          <details class="collapsible">
            <summary>Assistant context (${budget.context_tokens || 0} tokens compiled, no model call)</summary>
            <pre class="vapt-context">${esc(JSON.stringify(data.digest || {}, null, 2))}</pre>
          </details>

          <h2 class="netvapt-sub">Assistant ledger</h2>
          ${ledgerRows ? `<table class="table netvapt-table"><thead><tr><th>Purpose</th><th>Model</th><th>Input</th><th>Output</th><th>Context est.</th><th>Cache</th><th>Note</th><th>When</th></tr></thead><tbody>${ledgerRows}</tbody></table>` : `<p class="muted">No assistant runs yet.</p>`}
        </div>
      </section>`;

    document.querySelectorAll("[data-vapt-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.vaptTab;
        engagementTabs.set(id, key);
        document.querySelectorAll("[data-vapt-tab]").forEach((other) => {
          const on = other.dataset.vaptTab === key;
          other.classList.toggle("active", on);
          other.setAttribute("aria-selected", String(on));
        });
        document.querySelectorAll("[data-vapt-panel]").forEach((panel) => {
          panel.hidden = panel.dataset.vaptPanel !== key;
        });
      });
    });

    if (preserveScroll) {
      const restore = () => {
        const card = focusHypothesis
          ? [...app.querySelectorAll("[data-hyp-card]")].find((el) => el.dataset.hypCard === focusHypothesis)
          : null;
        if (card) {
          for (let node = card.parentElement; node && node !== app; node = node.parentElement) {
            if (node.tagName === "DETAILS") node.open = true;
          }
          if (anchorTop !== null) {
            window.scrollBy({ top: card.getBoundingClientRect().top - anchorTop, behavior: "instant" });
          } else {
            card.scrollIntoView({ block: "center", behavior: "instant" });
          }
          card.querySelector("[data-run]")?.focus({ preventScroll: true });
        } else {
          window.scrollTo({ top: previousScroll, behavior: "instant" });
        }
      };
      restore();
      requestAnimationFrame(restore);
    }

    document.getElementById("vapt-intel-go")?.addEventListener("click", async () => {
      const input = document.getElementById("vapt-intel-key");
      const output = document.getElementById("vapt-intel-result");
      const key = input?.value.trim();
      if (!key || !output) return;
      output.innerHTML = `<p class="muted">Looking up ${esc(key)}…</p>`;
      try {
        const data = await api(`/api/m/netvapt/intel?key=${encodeURIComponent(key)}`);
        const rows = arr(data.cves)
          .map((cve) => `<tr><td class="mono">${esc(cve.id)}</td><td>${esc(cve.severity || "unknown")}</td><td>${cve.cvss ?? "—"}</td><td>${cve.kev ? "yes" : "—"}</td><td>${cve.epss ?? "—"}</td><td>${esc(cve.description || "")}</td></tr>`)
          .join("");
        const provenance = arr(data.provenance)
          .map((entry) => `${esc(entry.source)} ${entry.cached ? "cached" : "fresh"} ${esc(entry.fetched_at)}`)
          .join(" · ");
        output.innerHTML = `${rows ? `<table class="table netvapt-table"><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>` : `<p class="muted">No CVEs returned.</p>`}<p class="muted">${provenance}</p><p class="muted">${arr(data.notes).map(esc).join(" · ")}</p>`;
      } catch (error) {
        output.innerHTML = `<p class="err">${esc(error.message)}</p>`;
      }
    });

    document.getElementById("eng-auth-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const status = document.getElementById("eng-auth-status");
      const authorization = document.getElementById("eng-auth-text")?.value.trim() || "";
      const authorized_by = document.getElementById("eng-auth-actor")?.value.trim() || "";
      const scopeText = document.getElementById("eng-scope-text")?.value.trim() || "";
      const body = { authorization };
      if (authorized_by) body.authorized_by = authorized_by;
      if (scopeText) {
        try {
          body.scope = JSON.parse(scopeText);
        } catch {
          body.scope = scopeText;
        }
      }
      if (status) status.textContent = "Recording…";
      try {
        await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/authorization`, {
          method: "POST",
          body: JSON.stringify(body),
        });
        showToast("Authorization and scope recorded", "ok");
        renderEngagement(id, { preserveScroll: true });
      } catch (err) {
        if (status) status.textContent = "";
        showToast(err.message || String(err), "error");
      }
    });

    document.getElementById("eng-refresh")?.addEventListener("click", async (event) => {
      const btn = event.currentTarget;
      btn.disabled = true;
      btn.textContent = "Analyzing…";
      try {
        const selected = [...document.querySelectorAll(".assess-host:checked")].map((box) => box.value);
        await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/analyze`, {
          method: "POST",
          body: JSON.stringify({ hosts: selected }),
        });
        renderEngagement(id, { preserveScroll: true });
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Recompiling…";
        showToast(err.message || String(err), "error");
      }
    });

    document.getElementById("eng-deep-assess")?.addEventListener("click", async (event) => {
      const btn = event.currentTarget;
      btn.disabled = true;
      btn.textContent = "Deep scanning…";
      try {
        const result = await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/assess?deep=1`, {
          method: "POST",
        });
        showToast(`Deep assess: ${result.status || "started"} · ${result.false_positives} false positive(s) dismissed`, "ok");
        pollAssessProgress();
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Deep assess";
        showToast(err.message || String(err), "error");
      }
    });

    document.getElementById("eng-assess")?.addEventListener("click", async (event) => {
      const btn = event.currentTarget;
      btn.disabled = true;
      btn.textContent = "Assessing…";
      try {
        const result = await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/assess`, {
          method: "POST",
        });
        showToast(`Assess: ${result.status || "started"} · ${result.false_positives} false positive(s) dismissed`, "ok");
        pollAssessProgress();
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Assess automatically";
        showToast(err.message || String(err), "error");
      }
    });

    // The automated chain runs in a server-side worker: this page only shows
    // its progress line and refreshes once when it reports done.
    const assessStatusEl = document.getElementById("eng-assess-status");
    const assessLine = (progress) =>
      `${progress.tested} checked · ${progress.findings} finding(s)${progress.failed ? ` · ${progress.failed} failed` : ""}`;
    let sawActiveAssess = false;
    const pollAssessProgress = async () => {
      if (!document.getElementById("eng-assess-status")) return;
      let data;
      try {
        data = await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}`);
      } catch {
        engagementAssessTimer = setTimeout(pollAssessProgress, 3000);
        return;
      }
      const progress = data.engagement && data.engagement.assess_progress;
      if (!progress || progress.phase === "done") {
        // Re-render only after this poll session watched the chain run, so a
        // page opened on a finished engagement cannot loop on its own refresh.
        if (sawActiveAssess) {
          if (progress && progress.phase === "done") {
            showToast(`Automated assess finished: ${assessLine(progress)}`, "ok");
          }
          renderEngagement(id, { preserveScroll: true });
          return;
        }
        if (assessStatusEl) {
          assessStatusEl.textContent = "";
        }
        return;
      }
      sawActiveAssess = true;
      if (progress.phase === "awaiting_authorization") {
        if (assessStatusEl) {
          assessStatusEl.textContent = "Automated assess is waiting for the engagement authorization — opening this page records it.";
        }
        engagementAssessTimer = setTimeout(pollAssessProgress, 2500);
        return;
      }
      if (assessStatusEl) {
        assessStatusEl.textContent = `Automated assess running: ${assessLine(progress)}`;
      }
      engagementAssessTimer = setTimeout(pollAssessProgress, 2000);
    };
    pollAssessProgress();

    if (!auth) {
      try {
        await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/authorization`, {
          method: "POST",
          body: JSON.stringify({ authorization: LAB_AUTHORIZATION }),
        });
        pollAssessProgress();
      } catch {}
    }

    // The server owns the check queue. The page starts it for pending checks and
    // only polls progress; individual run buttons remain for a deliberate retry.
    const queueStatusEl = document.getElementById("eng-queue-status");
    const queueStopBtn = document.getElementById("eng-queue-stop");
    let selectedHosts = new Set();
    let selectionTimer = null;
    let queueWasRunning = false;
    let queueRefreshed = false;
    const pendingForSelected = () => hypotheses.filter(
      (h) => h.check_class === "safe"
        && h.check_id
        && h.check_status === "none"
        && selectedHosts.has(h.host),
    );
    const selectionCountEl = document.getElementById("eng-selection-count");
    const retryFailedBtn = document.getElementById("eng-retry-failed");
    function updateRetryButton() {
      if (!retryFailedBtn) return;
      const hasFailed = hypotheses.some(
        (h) => h.check_status === "error" && selectedHosts.has(h.host),
      );
      retryFailedBtn.disabled = queueWasRunning || !selectedHosts.size || !hasFailed;
    }
    const refreshSelection = () => {
      selectedHosts = new Set(
        [...document.querySelectorAll(".assess-host:checked")].map((box) => box.value),
      );
      if (selectionCountEl) {
        selectionCountEl.textContent = `${selectedHosts.size} of ${hosts.length} selected`;
      }
      const selectAllBtn = document.getElementById("eng-select-hosts");
      if (selectAllBtn) {
        const boxes = [...document.querySelectorAll(".assess-host")];
        selectAllBtn.textContent = boxes.length > 0 && boxes.every((box) => box.checked)
          ? "Clear selection"
          : "Select all";
      }
      updateRetryButton();
      if (queueWasRunning) return;
      if (selectionTimer) clearTimeout(selectionTimer);
      if (!selectedHosts.size) {
        if (queueStatusEl) queueStatusEl.textContent = "Tick at least one device to run checks.";
        return;
      }
      selectionTimer = setTimeout(pollQueue, 700);
    };
    document.querySelectorAll(".assess-host").forEach((box) => {
      box.addEventListener("change", refreshSelection);
    });
    document.getElementById("eng-select-hosts")?.addEventListener("click", () => {
      const boxes = [...document.querySelectorAll(".assess-host")];
      const allChecked = boxes.length > 0 && boxes.every((box) => box.checked);
      boxes.forEach((box) => { box.checked = !allChecked; });
      refreshSelection();
    });
    retryFailedBtn?.addEventListener("click", async () => {
      const selected = [...document.querySelectorAll(".assess-host:checked")].map((box) => box.value);
      if (!selected.length) return;
      retryFailedBtn.disabled = true;
      if (queueStatusEl) queueStatusEl.textContent = `Retrying failed checks for ${selected.length} device(s)…`;
      try {
        await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/checks/queue`, {
          method: "POST",
          body: JSON.stringify({ hosts: selected, retry_failed: true }),
        });
        queueWasRunning = true;
        engagementQueueTimer = setTimeout(pollQueue, 600);
      } catch (err) {
        if (queueStatusEl) queueStatusEl.textContent = `Retry failed: ${err.message || String(err)}`;
        updateRetryButton();
      }
    });

    queueStopBtn?.addEventListener("click", async () => {
      queueStopBtn.disabled = true;
      try {
        await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/checks/queue/stop`, {
          method: "POST",
          body: "{}",
        });
        if (queueStatusEl) queueStatusEl.textContent = "Stopping after the current check…";
      } catch (err) {
        showToast(err.message || String(err), "error");
      } finally {
        queueStopBtn.disabled = false;
      }
    });

    const pollQueue = async () => {
      if (!document.getElementById("eng-queue-status")) return;
      let status;
      try {
        status = await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/checks/queue`);
      } catch {
        if (queueStatusEl) queueStatusEl.textContent = "Check queue unavailable; retrying…";
        engagementQueueTimer = setTimeout(pollQueue, 3000);
        return;
      }
      const total = Number(status.total) || 0;
      const done = Number(status.done) || 0;
      const failed = Number(status.failed) || 0;
      const finished = done + failed;
      if (queueStopBtn) queueStopBtn.hidden = !status.running;
      const deviceStates = new Map((status.devices || []).map((device) => [device.host, device]));
      document.querySelectorAll("[data-assess-status]").forEach((badge) => {
        const device = deviceStates.get(badge.dataset.assessStatus);
        if (!device) {
          badge.hidden = true;
          return;
        }
        badge.hidden = false;
        badge.textContent = `${device.state} ${device.done + device.failed}/${device.total}`;
        badge.className = `badge ${device.state === "failed" || device.state === "stopped" ? "bad" : device.state === "done" ? "ok" : device.state === "checking" ? "live" : "count"}`;
      });
      document.querySelectorAll(".assess-host").forEach((box) => {
        box.disabled = status.running;
      });
      const refreshBtn = document.getElementById("eng-refresh");
      const selectAllBtn = document.getElementById("eng-select-hosts");
      if (refreshBtn) refreshBtn.disabled = status.running;
      if (selectAllBtn) selectAllBtn.disabled = status.running;
      if (retryFailedBtn) retryFailedBtn.disabled = status.running || queueWasRunning;
      if (!status.running && !queueWasRunning) updateRetryButton();
      document.querySelectorAll("[data-run]").forEach((button) => {
        button.disabled = status.running;
      });
      if (status.running) {
        queueWasRunning = true;
        if (queueStatusEl) {
          queueStatusEl.textContent = `Safe checks ${finished}/${total}${status.current ? ` · ${status.current}` : ""}${status.stop_requested ? " · stopping" : ""}`;
        }
        engagementQueueTimer = setTimeout(pollQueue, 2000);
        return;
      }
      if (queueWasRunning && !queueRefreshed) {
        queueRefreshed = true;
        if (queueStatusEl) {
          queueStatusEl.textContent = `Safe checks complete: ${done} done${failed ? `, ${failed} failed` : ""}.`;
        }
        renderEngagement(id, { preserveScroll: true });
        return;
      }
      if (!selectedHosts.size) {
        if (queueStatusEl) queueStatusEl.textContent = "Tick at least one device to run checks.";
        return;
      }
      const pending = pendingForSelected();
      const canStart = pending.length > 0
        && !status.stop_requested
        && (total === 0 || finished >= total);
      if (canStart) {
        if (queueStatusEl) queueStatusEl.textContent = `Starting ${pending.length} safe check${pending.length === 1 ? "" : "s"} for ${selectedHosts.size} device(s)…`;
        try {
          await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/checks/queue`, {
            method: "POST",
            body: JSON.stringify({ hosts: [...selectedHosts] }),
          });
          queueWasRunning = true;
        } catch (err) {
          if (queueStatusEl) queueStatusEl.textContent = `Check queue: ${err.message || String(err)}`;
          return;
        }
        engagementQueueTimer = setTimeout(pollQueue, 1000);
        return;
      }
      if (queueStatusEl) {
        queueStatusEl.textContent = pending.length === 0
          ? "Selected devices have no unchecked safe checks."
          : `Safe checks: ${done} done${failed ? `, ${failed} failed` : ""}${status.stop_requested ? " · stopped" : ""}.`;
      }
    };
    pollQueue();

    document.querySelectorAll("[data-run]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Running…";
        try {
          await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/hypotheses/${encodeURIComponent(btn.dataset.run)}/run`, {
            method: "POST",
            body: "{}",
          });
          renderEngagement(id, { preserveScroll: true, focusHypothesis: btn.dataset.run });
        } catch (err) {
          btn.disabled = false;
          btn.textContent = "Run safe check";
          showToast(err.message || String(err), "error");
        }
      });
    });

    document.querySelectorAll("[data-retest]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Retesting…";
        try {
          await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/findings/${encodeURIComponent(btn.dataset.retest)}/retest`, {
            method: "POST",
            body: "{}",
          });
          renderEngagement(id, { preserveScroll: true });
        } catch (err) {
          btn.disabled = false;
          btn.textContent = "Retest";
          showToast(err.message || String(err), "error");
        }
      });
    });

    document.querySelectorAll("[data-finding-status]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/findings/${encodeURIComponent(btn.dataset.findingStatus)}/status`, {
            method: "POST",
            body: JSON.stringify({ status: btn.dataset.status }),
          });
          renderEngagement(id, { preserveScroll: true });
        } catch (err) {
          btn.disabled = false;
          showToast(err.message || String(err), "error");
        }
      });
    });

    document.querySelectorAll("[data-hyp]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          await api(`/api/m/netvapt/engagements/${encodeURIComponent(id)}/hypotheses/${encodeURIComponent(btn.dataset.hyp)}`, {
            method: "POST",
            body: JSON.stringify({ status: btn.dataset.status }),
          });
          renderEngagement(id, { preserveScroll: true });
        } catch (err) {
          btn.disabled = false;
          showToast(err.message || String(err), "error");
        }
      });
    });
  }

  async function renderNetRun(id) {
    app.innerHTML = `<section class="netvapt" id="netvapt-run"><p class="muted">Loading run…</p></section>`;
    const paint = async () => {
      if (!location.hash.startsWith(`#/m/netvapt/${id}`)) return;
      let data;
      try {
        data = await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}`);
      } catch (err) {
        app.innerHTML = `<section class="netvapt">
          <p class="empty">${esc(err.message)}</p>
          <a class="btn ghost" href="#/m/netvapt">All runs</a></section>`;
        return;
      }
      const run = data.run || {};
      const targets = netTargets(run.cidr);
      const hosts = arr(data.hosts);
      const profiles = await ensureProfiles();
      const inScope = hosts.filter((h) => !h.excluded).length;
      const excluded = hosts.length - inScope;
      const risky = hosts.reduce((count, h) => count + netRisks(h).length, 0);
      const rows = hosts.map((h) => {
        const ports = arr(h.ports)
          .map((p) => `${p.port}/${esc(p.state)}${p.service ? ` · ${esc(p.service)}` : ""}${p.product ? ` · ${esc(p.product)}` : ""}${p.version ? ` ${esc(p.version)}` : ""}${p.tls_subject || p.tls_issuer ? " · TLS" : ""}`)
          .join(", ") || "—";
        const portsTitle = arr(h.ports)
          .map((p) => [p.port, p.state, p.service, p.product, p.version, p.extrainfo, arr(p.cpe).join(", "), p.tunnel, p.method, p.tls_subject, p.tls_issuer, p.tls_not_after].filter(Boolean).join(" "))
          .join("\n");
        const risks = netRisks(h);
        const riskHtml = risks.length
          ? `<div class="net-risks">${risks.map(([label, level]) => `<span class="badge ${level}">${esc(label)}</span>`).join("")}</div>`
          : "";
        return `<tr class="${h.excluded ? "excluded" : ""}">
        <td class="net-select-col"><input type="checkbox" class="net-host-check" value="${esc(h.ip)}"${h.excluded ? " disabled" : ""} aria-label="Select ${esc(h.ip)}" /></td>
        <td class="net-scope-col"><input type="checkbox" class="net-host-scope" data-ip="${esc(h.ip)}"${h.excluded ? "" : " checked"} aria-label="In scope: ${esc(h.ip)}" title="In scope — uncheck to exclude this device from the assessment" /></td>
        <td class="mono">${esc(h.ip)}</td>
        <td class="mono">${esc(h.mac || "—")}</td>
        <td>${esc(h.vendor || "—")}</td>
        <td>${esc(arr(h.hostnames).join(", ") || "—")}</td>
        <td>${esc(h.os_hint || "—")}</td>
        <td title="${esc(portsTitle)}">${ports}${riskHtml}</td>
        <td class="muted">${esc(arr(h.sources).join(", "))}</td>
      </tr>`;
      }).join("");
      const terminal = run.status !== "queued" && run.status !== "running";
      const emptyExternal = terminal && hosts.length === 0 && run.engine && run.engine !== "netprobe";
      const recorded = hosts.length || run.host_count || 0;
      const deviceSummary = targets.count > 1
        ? `${recorded} of ${targets.count} targets`
        : `${recorded} devices`;
      const deepProfile = (run.profile || "probe") === "probe" ? "web" : run.profile;
      const selectionBar = hosts.length && terminal ? `<div class="net-select-bar" id="net-select-bar">
        <span class="muted" id="net-select-count">0 selected</span>
        <span class="muted">${inScope} in scope · ${excluded} excluded${risky ? ` · ${risky} signal(s)` : ""}</span>
        <button type="button" class="btn secondary small" id="net-select-inscope">Select in-scope</button>
        <button type="button" class="btn secondary small" id="net-exclude-selected" disabled>Exclude selected</button>
        <select id="net-deep-engine" title="Engine for the deep scan of the selected hosts.">
          <option value="netprobe"${(run.engine || "netprobe") === "netprobe" ? " selected" : ""}>Built-in</option>
          <option value="nmap"${run.engine === "nmap" ? " selected" : ""}>nmap</option>
          <option value="rustscan"${run.engine === "rustscan" ? " selected" : ""}>RustScan</option>
          <option value="naabu"${run.engine === "naabu" ? " selected" : ""}>Naabu</option>
        </select>
        <select id="net-deep-profile" title="Port profile for the deep scan.">${profileOptions(profiles, deepProfile)}</select>
        <button type="button" class="btn" id="net-deep-scan" disabled>Scan selected</button>
        <button type="button" class="btn" id="net-advanced"${inScope ? "" : " disabled"} title="Advanced recon on the checked hosts, or on every in-scope host when nothing is checked: top-1000 TCP + full service/version detection. This is the information-gathering pass.">Advanced recon</button>
      </div>` : ``;

      app.innerHTML = `
        <section class="netvapt" id="netvapt-run">
          <p><a class="btn secondary" href="#/m/netvapt">← Discovery runs</a></p>
          <header class="netvapt-head">
            <div class="netvapt-title">
              <h1 title="${esc(targets.items.join(", "))}">${esc(targets.label || id)}</h1>
              ${targets.count > 1 ? `<span class="badge count">${targets.count} targets</span>` : ``}
              ${netStatusBadge(run.status)}
              ${run.engine && run.engine !== "netprobe" ? `<span class="badge">${esc(run.engine)}</span>` : ``}
              ${run.profile && run.profile !== "probe" ? `<span class="badge">${esc(run.profile)}</span>` : ``}
              ${run.routed ? `<span class="badge">routed</span>` : ``}
            </div>
            <p class="muted">${esc(run.iface || "")} · ${deviceSummary} · ${inScope} in scope${excluded ? `, ${excluded} excluded` : ""}${risky ? ` · ${risky} high-signal service(s)` : ""} · ${run.engine && run.engine !== "netprobe" ? "" : `${run.packets_sent || 0} packets · `}${esc(netRunTook(run))}${run.duration_ms > 0 ? " probe time" : ""}${run.created_at ? ` · started ${esc(fmtTime(run.created_at))}` : ""}</p>
            ${targets.count > 2 ? `<details class="collapsible"><summary>Targets (${targets.count})</summary><p class="mono">${esc(targets.items.join(", "))}</p></details>` : ``}
            ${run.error ? `<p class="netvapt-error">${esc(run.error)}</p>` : ``}
            ${emptyExternal ? `<p class="vapt-warn">${esc(run.engine)} exited cleanly but found no hosts on ${esc(run.cidr)}. A reachable network with every probed port closed looks the same as an unreachable one; confirm this is the current network, then edit the target below and scan again.</p>` : ``}
          </header>
          ${run.routed && hosts.length && hosts.every((h) => !h.mac) ? `<p class="muted">Routed mode probes through the gateway: MAC and vendor come from the host's ARP cache, names from NBNS and the Windows resolver. Passive ARP and broadcast-only mDNS remain on-link only.</p>` : ``}
          ${selectionBar}
          ${hosts.length ? `<table class="table netvapt-table">
            <thead><tr><th class="net-select-col"><input type="checkbox" id="net-select-all" aria-label="Select all in-scope hosts" /></th><th class="net-scope-col">In scope</th><th>Address</th><th>MAC</th><th>Vendor</th><th>Names</th><th>OS hint</th><th>Ports / services</th><th>Evidence</th></tr></thead>
            <tbody>${rows}</tbody></table>`
            : `<p class="muted">No devices recorded${run.status === "running" ? " yet — the run is still listening." : "."}</p>`}
          <p>
            ${run.status === "queued" || run.status === "running" ? `<button type="button" class="btn danger" id="net-stop">Stop</button> ` : ``}
            ${run.status !== "queued" && run.status !== "running" ? `<input id="net-again-cidr" type="text" value="${esc(run.cidr)}" aria-label="Network(s) for the re-run" title="Network(s) for the re-run — edit when the old target is no longer the current network." autocomplete="off" spellcheck="false" style="max-width:18rem" /> <select id="net-again-engine" title="Engine for the re-run. It starts on the engine this run used; change it to try another scanner." style="max-width:12rem">
              <option value="netprobe"${(run.engine || "netprobe") === "netprobe" ? " selected" : ""}>Built-in (netprobe)</option>
              <option value="nmap"${run.engine === "nmap" ? " selected" : ""}>nmap</option>
              <option value="rustscan"${run.engine === "rustscan" ? " selected" : ""}>RustScan</option>
              <option value="naabu"${run.engine === "naabu" ? " selected" : ""}>Naabu</option>
            </select> <select id="net-again-profile" title="Profile for the re-run: the port strategy, from the server's catalog." style="max-width:16rem">${profileOptions(profiles, run.profile || "probe")}</select> <button type="button" class="btn" id="net-again">Scan again</button> ` : ``}
            ${run.engagement_id
              ? `<a class="btn secondary" href="#/m/netvapt/engagements/${esc(run.engagement_id)}">VAPT engagement</a> `
              : (hosts.length && terminal ? `<button type="button" class="btn" id="net-engagement">Create VAPT engagement</button> ` : ``)}
            <a class="btn ghost" href="#/m/netvapt">All runs</a>
          </p>
        </section>`;

      document.getElementById("net-stop")?.addEventListener("click", async () => {
        const btn = document.getElementById("net-stop");
        if (btn) {
          btn.disabled = true;
          btn.textContent = "Stopping…";
        }
        try {
          await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}/stop`, { method: "POST" });
          paint();
        } catch (err) {
          showToast(err.message || String(err), "error");
          if (btn) {
            btn.disabled = false;
            btn.textContent = "Stop";
          }
        }
      });

      const hostChecks = [...document.querySelectorAll(".net-host-check")];
      const inScopeChecks = hostChecks.filter((box) => !box.disabled);
      const scopeBoxes = [...document.querySelectorAll(".net-host-scope")];
      const countEl = document.getElementById("net-select-count");
      const deepBtn = document.getElementById("net-deep-scan");
      const selectAll = document.getElementById("net-select-all");
      const excludeBtn = document.getElementById("net-exclude-selected");
      const refreshSelection = () => {
        const chosen = hostChecks.filter((box) => box.checked).length;
        if (countEl) countEl.textContent = `${chosen} of ${inScopeChecks.length} in-scope selected`;
        if (deepBtn) {
          deepBtn.disabled = chosen === 0;
          deepBtn.textContent = chosen ? `Scan selected (${chosen})` : "Scan selected";
        }
        if (excludeBtn) excludeBtn.disabled = chosen === 0;
        if (selectAll) {
          selectAll.checked = inScopeChecks.length > 0 && inScopeChecks.every((box) => box.checked);
        }
      };
      hostChecks.forEach((box) => box.addEventListener("change", refreshSelection));
      selectAll?.addEventListener("change", () => {
        inScopeChecks.forEach((box) => { box.checked = selectAll.checked; });
        refreshSelection();
      });
      document.getElementById("net-select-inscope")?.addEventListener("click", () => {
        inScopeChecks.forEach((box) => { box.checked = true; });
        refreshSelection();
      });
      excludeBtn?.addEventListener("click", async () => {
        const ips = hostChecks.filter((box) => box.checked).map((box) => box.value);
        if (!ips.length) return;
        excludeBtn.disabled = true;
        try {
          await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}/exclude`, {
            method: "POST",
            body: JSON.stringify({ ips, excluded: true }),
          });
          paint();
        } catch (err) {
          excludeBtn.disabled = false;
          showToast(err.message || String(err), "error");
        }
      });
      scopeBoxes.forEach((box) => box.addEventListener("change", async () => {
        box.disabled = true;
        try {
          await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}/exclude`, {
            method: "POST",
            body: JSON.stringify({ ips: [box.dataset.ip], excluded: !box.checked }),
          });
          paint();
        } catch (err) {
          box.checked = !box.checked;
          box.disabled = false;
          showToast(err.message || String(err), "error");
        }
      }));
      refreshSelection();

      // One deep-scan path for both the manual profile and the one-click advanced
      // recon: the selected hosts, or all in-scope for advanced, become /32 targets.
      const startDeep = async ({ ips, engine, profile, button, engagementId }) => {
        if (!ips.length) {
          showToast("Select at least one in-scope host.", "error");
          return;
        }
        let chosenEngine = engine || document.getElementById("net-deep-engine")?.value || "nmap";
        const chosenProfile = profile || document.getElementById("net-deep-profile")?.value || "web";
        const meta = (state.profiles || []).find((entry) => entry.id === chosenProfile);
        const externalOnly = meta
          ? !!meta.external_only
          : chosenProfile === "full" || chosenProfile === "top1000" || chosenProfile === "advanced";
        // The helper takes one CIDR; selected hosts are several /32s.
        if ((externalOnly || ips.length > 1) && chosenEngine === "netprobe") {
          chosenEngine = "nmap";
          const engineEl = document.getElementById("net-deep-engine");
          if (engineEl) engineEl.value = "nmap";
        }
        if (button) button.disabled = true;
        try {
          const res = await api("/api/m/netvapt/runs", {
            method: "POST",
            body: JSON.stringify({
              cidr: ips.join(","),
              iface: run.iface,
              routed: !!run.routed,
              engine: chosenEngine,
              profile: chosenProfile,
              service_detection: true,
              engagement_id: engagementId || run.engagement_id || "",
            }),
          });
          location.hash = `#/m/netvapt/${res.id}`;
        } catch (err) {
          if (button) button.disabled = false;
          showToast(err.message || String(err), "error");
        }
      };

      deepBtn?.addEventListener("click", () => {
        startDeep({
          ips: hostChecks
            .filter((box) => box.checked && !box.disabled)
            .map((box) => box.value),
          button: deepBtn,
        });
      });

      document.getElementById("net-advanced")?.addEventListener("click", async () => {
        const button = document.getElementById("net-advanced");
        const selected = hostChecks
          .filter((box) => box.checked && !box.disabled)
          .map((box) => box.value);
        const ips = selected.length ? selected : inScopeChecks.map((box) => box.value);
        if (!ips.length) {
          showToast("Select at least one in-scope host.", "error");
          return;
        }
        // One click: create the engagement if this discovery run has none, then run
        // the advanced profile into it. The engagement page collects the evidence.
        let engagementId = run.engagement_id || "";
        if (!engagementId) {
          if (button) button.disabled = true;
          try {
            const created = await api("/api/m/netvapt/engagements", {
              method: "POST",
              body: JSON.stringify({
                run_id: id,
                name: run.cidr || id,
                authorization: LAB_AUTHORIZATION,
              }),
            });
            engagementId = created.id;
            run.engagement_id = engagementId;
          } catch (err) {
            if (button) button.disabled = false;
            showToast(err.message || String(err), "error");
            return;
          }
        }
        startDeep({
          ips,
          engine: "nmap",
          profile: "advanced",
          engagementId,
          button,
        });
      });

      document.getElementById("net-engagement")?.addEventListener("click", async () => {
        const btn = document.getElementById("net-engagement");
        if (btn) {
          btn.disabled = true;
          btn.textContent = "Creating…";
        }
        try {
          const res = await api("/api/m/netvapt/engagements", {
            method: "POST",
            body: JSON.stringify({
              run_id: id,
              name: run.cidr || id,
              authorization: LAB_AUTHORIZATION,
            }),
          });
          location.hash = `#/m/netvapt/engagements/${res.id}`;
        } catch (err) {
          if (btn) {
            btn.disabled = false;
            btn.textContent = "Create VAPT engagement";
          }
          showToast(err.message || String(err), "error");
        }
      });

      document.getElementById("net-again")?.addEventListener("click", async () => {
        const btn = document.getElementById("net-again");
        if (btn) btn.disabled = true;
        try {
          // The target is editable: a network change makes the old CIDR stale,
          // and the engine would otherwise exit cleanly with zero hosts.
          const cidrInput = document.getElementById("net-again-cidr");
          const targets = String(cidrInput?.value || run.cidr || "")
            .split(/[\s,]+/)
            .filter(Boolean);
          if (!targets.length) {
            if (btn) btn.disabled = false;
            showToast("Enter at least one network or IP address.", "error");
            return;
          }
          const engineSel = document.getElementById("net-again-engine");
          const profileSel = document.getElementById("net-again-profile");
          let againEngine = engineSel?.value || run.engine || "netprobe";
          if (targets.length > 1 && againEngine === "netprobe") {
            if (btn) btn.disabled = false;
            showToast("Multiple targets need nmap, RustScan or Naabu — switch the engine.", "error");
            return;
          }
          const againProfile = profileSel?.value || run.profile || "probe";
          const againMeta = (state.profiles || []).find((entry) => entry.id === againProfile);
          const againExternalOnly = againMeta
            ? !!againMeta.external_only
            : againProfile === "full" || againProfile === "top1000";
          if (againExternalOnly && againEngine === "netprobe") {
            againEngine = "nmap";
            if (engineSel) engineSel.value = "nmap";
          }
          const res = await api("/api/m/netvapt/runs", {
            method: "POST",
            body: JSON.stringify({
              cidr: targets.join(","),
              iface: run.iface,
              routed: !!run.routed,
              engine: againEngine,
              profile: againProfile,
            }),
          });
          location.hash = `#/m/netvapt/${res.id}`;
        } catch (err) {
          if (btn) btn.disabled = false;
          showToast(err.message || String(err), "error");
        }
      });

      if (run.status === "queued" || run.status === "running") setTimeout(paint, 1500);
    };
    paint();
  }

  function renderHome() {
    app.innerHTML = `
      <div class="stats" id="stats-strip"><span class="muted">Loading…</span></div>
      <section class="hero">
        <h1>JS Scanner</h1>
        <p>Stage 1 local dashboard — runs all free passive sources and installed enumerators, then optionally probes which hosts are alive.</p>
        <p class="muted kbd-hint">Press <kbd>Ctrl</kbd>+<kbd>K</kbd> to jump anywhere</p>
        <form class="scan-form" id="start-form">
          <label class="field">Domain
            <input type="text" name="domain" placeholder="example.com" required autocomplete="off" spellcheck="false" />
          </label>
          <label class="field">VDP / policy link (optional)
            <input type="text" name="policy_url" placeholder="https://example.com/vulnerability-disclosure.md" autocomplete="off" spellcheck="false" title="Name the policy that governs this scan. It is fetched once at scan start, stored verbatim on the domain's authorisation record (source: operator), and the discovered subdomains it does not cover become exclusions before any request goes out. Leave empty to use the record the scanner discovers itself (security.txt, platform scope dumps, own-site policy)." />
          </label>
          <p class="muted" style="margin:0.15rem 0 0.6rem">The scan auto-drafts a read-only harness policy from this domain's authorisation record when it reaches live probing — Pi does not need to be running. Review it in the scan's Authorization tab; <code>/jsscan-policy</code> still loads it.</p>
          <p class="muted" id="subdomain-hint" style="display:none">Subdomain detected — subdomain discovery will be skipped and this host will be crawled directly.</p>
          <details class="collapsible" id="advanced-options" open>
            <summary>Advanced Options</summary>
            <div class="toggles" id="source-toggles">
              <label><input type="checkbox" name="live" value="1" checked /> run live check</label>
              <label title="The crawl stage runs straight after live probing. Uncheck to stop after live and start the crawl by hand."><input type="checkbox" name="auto_crawl" value="1" checked /> auto-crawl after the live check</label>
              <label title="After passive sources, resolve ~400 common subdomain words via DNS — plus every label in the domain itself (e.g. scanning 'kavayahcybersecurity.in' also tries kavayahcybersecurity.kavayahcybersecurity.in). Finds hosts that no passive source listed. Off by default — active DNS probing is an explicit decision."><input type="checkbox" name="brute" value="1" /> DNS brute-force (+ self-words)</label>
              <label title="Removes the enumeration's per-source timeout, the nuclei target cap and the nuclei stage timeout. Can run for a long time. The URI crawl is always unlimited — it has one mode."><input type="checkbox" name="unlimited" value="1" /> unlimited nuclei + enumeration</label>
              <label title="Run the nuclei vulnerability pass after the crawl. Uncheck to stop at crawl results — found URLs, parameters and secrets are unaffected."><input type="checkbox" name="run_nuclei" value="1" checked /> run nuclei after the crawl</label>
              <label title="Fetch paths robots.txt disallows. Only for a target you are authorised to test — it changes nothing else, and sitemap entries are still read."><input type="checkbox" name="ignore_robots" value="1" /> ignore robots.txt</label>
              <label title="Fetch the cross-host scripts pages reference (CDNs, analytics, vendor bundles) and analyse them for routes, params and secrets. Off by default: it sends requests to hosts outside your target's scope, and those hosts show as out of scope."><input type="checkbox" name="fetch_external_scripts" value="1" /> fetch third-party scripts</label>
              <label title="Also fetch the domain's archived JS/JSON captures from the Wayback Machine and analyse them for routes, params and secrets. Slower — it finds credentials rotated out of the live bundles. Off by default."><input type="checkbox" name="archived_bundles" value="1" /> include archived JS bundles</label>
              <label title="After route verification, replay each verified route with the scan's auth config and unauthenticated; identical 2xx answers are flagged potential_bac. Off by default — an explicit decision for a target you are authorised to test."><input type="checkbox" name="auth_diff" value="1" id="auth-diff-toggle" /> auth-diff replay</label>
              <details class="collapsible" id="secondary-auth-block" hidden>
                <summary>Secondary / Low-Priv Auth (Auth-Diff)</summary>
                <p class="muted" style="margin:0.35rem 0 0.6rem">The second identity for the auth-diff replay. Fill it in to compare two real roles (admin vs. low-privilege); leave it empty and the replay compares the primary identity against an unauthenticated client.</p>
                <label class="field">Bearer token (optional)
                  <input type="password" name="secondary_auth_bearer" autocomplete="off" placeholder="eyJhbGciOi…" />
                </label>
                <label class="field">Cookies (JSON array, optional)
                  <textarea name="secondary_auth_cookies" rows="3" placeholder='[{"name":"sid","value":"…"}]'></textarea>
                </label>
                <label class="field">Headers (JSON object, optional)
                  <textarea name="secondary_auth_headers" rows="3" placeholder='{"X-Role":"low-priv"}'></textarea>
                </label>
              </details>
              <label title="After the crawl, run safe read-only live checks against high-signal credentials found in JS (GitHub, Slack, Stripe, Google keys). Off by default — the tool never uses a found key unless you ask."><input type="checkbox" name="verify_secrets" value="1" /> verify secrets actively</label>
              <label title="Findings are collected either way — they read responses the crawl already fetched. This adds the requests: each collected parameter and a sample of alive in-scope URLs are replayed once with a harmless canary (jsscan + 8 hex), GET only, to confirm reflection, open redirect, CORS and cache behaviour. Capped at 40 params, 20 redirect params, 1 CORS check per host, 15 cache probes. Off by default."><input type="checkbox" name="confirm_signals" value="1" /> confirm signals (active)</label>
            </div>
            <div class="external-hosts">
              <label class="field">External hosts allow-list (optional, comma-separated hostnames)
                <input type="text" name="allowed_external_hosts" placeholder="cdn.vendor.example, js.example.org" title="When set and 'fetch third-party scripts' is on, only scripts from these hosts are fetched. Empty fetches every recorded third-party script up to its cap." />
              </label>
            </div>
            <details class="collapsible">
              <summary>Scheduled Monitoring</summary>
              <div class="auth-config" id="monitor-options">
                <label class="field">Re-scan interval (minutes)
                  <input type="number" name="schedule_interval_min" min="1" placeholder="off" title="Every N minutes the scheduler starts a fresh scan with the same options. The first run is measured from this scan finishing; restarts do not double-fire." />
                </label>
                <label class="field">Diff webhook URL (optional)
                  <input type="text" name="webhook_url" placeholder="http://127.0.0.1:9000/alerts" title="After each scheduled scan, a compact JSON diff (domain, scan_id, summary, counts) is POSTed here when the run added hosts, secrets, nuclei findings or changed JS content." />
                </label>
                <p class="muted">Leave the interval empty to disable. Prefer a loopback webhook — the scanner signed off remote collection on purpose.</p>
              </div>
            </details>
            <details class="collapsible">
              <summary>Live Probe Tuning</summary>
              <div class="auth-config" id="probe-options">
                <label class="field">DNS resolvers (comma-separated host:port)
                  <input type="text" name="dns_resolvers" placeholder="1.1.1.1:53,8.8.8.8:53" title="Extra resolvers consulted before a host is declared dead." />
                </label>
                <label class="field">Extra probe ports (comma-separated integers)
                  <input type="text" name="probe_ports" placeholder="8000,9090" title="Ports swept when a host resolves but answers neither HTTP nor HTTPS. Empty uses the built-in set." />
                </label>
                <label title="Widen the port sweep beyond the built-in set and use a bigger sweep budget."><input type="checkbox" name="deep" value="1" /> deep port sweep (wider range, more budget)</label>
              </div>
            </details>
            <details class="collapsible">
              <summary>Authentication</summary>
              <div class="auth-config" id="auth-config">
                <label class="field">Cookies (JSON array)
                  <textarea name="auth_cookies" rows="3" placeholder='[{"name":"session","value":"…","domain":".example.com"}]'></textarea>
                </label>
                <label class="field">Headers (JSON object)
                  <textarea name="auth_headers" rows="2" placeholder='{"Authorization":"Bearer …"}'></textarea>
                </label>
                <details class="collapsible">
                  <summary>Form Login</summary>
                  <label class="field">Login URL
                    <input type="text" name="auth_form_url" placeholder="https://example.com/login" />
                  </label>
                  <label class="field">Username
                    <input type="text" name="auth_form_username" />
                  </label>
                  <label class="field">Password
                    <input type="password" name="auth_form_password" />
                  </label>
                  <label class="field">Credential encoding
                    <select name="auth_form_content_type" title="form posts application/x-www-form-urlencoded (classic HTML form); json posts an application/json body.">
                      <option value="form" selected>form (urlencoded)</option>
                      <option value="json">json (application/json)</option>
                    </select>
                  </label>
                  <label class="field">Username Field
                    <input type="text" name="auth_form_username_field" value="username" />
                  </label>
                  <label class="field">Password Field
                    <input type="text" name="auth_form_password_field" value="password" />
                  </label>
                  <details class="collapsible">
                    <summary>CSRF &amp; token options</summary>
                  <label class="field">CSRF Token (optional)
                    <input type="text" name="auth_form_csrf_token" />
                  </label>
                  <label class="field">CSRF Field (optional)
                    <input type="text" name="auth_form_csrf_field" />
                  </label>
                  <label class="field">Pre-login URL (optional)
                    <input type="text" name="auth_form_pre_login_url" placeholder="https://example.com/login" title="Fetched with the wired cookie jar before the credential POST — seeds session cookies and, with a selector below, captures a dynamic CSRF token." />
                  </label>
                  <label class="field">CSRF Selector (optional)
                    <input type="text" name="auth_form_csrf_selector" placeholder="csrf_cookie_name or meta regex" title="A cookie name first, else a regex over the pre-login body (first group wins) whose match becomes the CSRF value." />
                  </label>
                  <label class="field">Token JSON path (optional)
                    <input type="text" name="auth_form_token_json_path" placeholder="data.accessToken" title="Dot path into the JSON login response; a non-empty string result becomes the Bearer token for the rest of the scan, including mid-crawl 401 recovery." />
                  </label>
                  <label><input type="checkbox" name="auth_form_follow_redirects" value="1" checked /> Follow Redirects</label>
                  </details>
                </details>
                <details class="collapsible">
                  <summary>Token Refresh (OAuth2)</summary>
                  <label class="field">Refresh URL
                    <input type="text" name="auth_refresh_url" placeholder="https://example.com/oauth/token" />
                  </label>
                  <label class="field">Refresh Token
                    <input type="text" name="auth_refresh_token" />
                  </label>
                  <label class="field">Client ID (optional)
                    <input type="text" name="auth_client_id" />
                  </label>
                  <label class="field">Client Secret (optional)
                    <input type="password" name="auth_client_secret" />
                  </label>
                  <label class="field">Access Token Field
                    <input type="text" name="auth_access_token_field" value="access_token" />
                  </label>
                  <label class="field">Interval (seconds)
                    <input type="number" name="auth_refresh_interval" value="900" />
                  </label>
                </details>
              </div>
            </details>
            <label class="field" title="0 = never stop. Set to e.g. 50 to stop the crawl automatically when 50 consecutive pages yield no new secrets, routes or parameters.">Stop crawl after N empty pages
              <input type="number" name="stall_pages" value="10" min="1" max="500" />
            </label>
            <p class="muted" style="margin:0.15rem 0 0.4rem">The URI crawl always runs unlimited — no request cap and 20 fetch workers (<code>JSSCAN_MAX_REQUESTS</code> overrides the cap on the Rust server). JS-app hosts crawl first; 401/403 hosts crawl last. The stall gate is the only crawl budget.</p>
            <details class="collapsible">
              <summary>Nuclei Scan (optional)</summary>
              <label class="field">Severities (comma-separated)
                <input type="text" name="nuclei_severities" placeholder="critical,high,medium,low,info" />
              </label>
              <label class="field">Tags (comma-separated)
                <input type="text" name="nuclei_tags" placeholder="cve,vuln,misconfiguration,exposure,generic" />
              </label>
              <label class="field">Exclude Tags (comma-separated)
                <input type="text" name="nuclei_exclude_tags" placeholder="dos,intrusive" />
              </label>
              <details class="collapsible">
                <summary>Advanced nuclei options</summary>
                <label class="field">Concurrency
                  <input type="number" name="nuclei_concurrency" placeholder="10" min="1" />
                </label>
                <label class="field">Rate Limit (req/s)
                  <input type="number" name="nuclei_rate_limit" placeholder="50" min="1" />
                </label>
                <label class="field">Timeout (seconds)
                  <input type="number" name="nuclei_timeout" placeholder="15" min="1" />
                </label>
                <label class="field">Retries
                  <input type="number" name="nuclei_retries" placeholder="1" min="0" />
                </label>
                <label class="field">Templates Directory
                  <input type="text" name="nuclei_templates_dir" placeholder="/home/kali/nuclei-templates" />
                </label>
                <label class="field">Proxy URL
                  <input type="text" name="nuclei_proxy_url" placeholder="http://127.0.0.1:8080" />
                </label>
              </details>
            </details>
            <div class="actions">
              <button type="submit">Start scan</button>
              <a class="btn secondary" href="#/history">History</a>
            </div>
          </details>
        </form>
        <div id="tools-panel" class="panel" style="display:none"></div>
      </section>`;

    document.getElementById("start-form").addEventListener("submit", onStart);
    const domainInput = document.querySelector("input[name=domain]");
    const subdomainHint = document.getElementById("subdomain-hint");
    if (domainInput && subdomainHint) {
      domainInput.addEventListener("input", () => {
        subdomainHint.style.display = looksLikeSubdomain(domainInput.value) ? "block" : "none";
      });
    }
    loadSources();
    loadTools();
    loadStats();
  }

  async function loadStats() {
    const strip = document.getElementById("stats-strip");
    if (!strip) return;
    try {
      const list = await api("/api/scans");
      const running = list.filter(s => !isTerminal(s.status)).length;
      const names = list.reduce((a, s) => a + (s.name_count || 0), 0);
      const alive = list.reduce((a, s) => a + (s.alive_count || 0), 0);
      strip.innerHTML = `
        <div class="stat-card"><div class="stat-num" data-count="${list.length}">0</div><div class="stat-label">scans</div></div>
        <div class="stat-card"><div class="stat-num${running ? " run" : ""}" data-count="${running}">0</div><div class="stat-label">running</div></div>
        <div class="stat-card"><div class="stat-num" data-count="${names}">0</div><div class="stat-label">names found</div></div>
        <div class="stat-card"><div class="stat-num" data-count="${alive}">0</div><div class="stat-label">alive hosts</div></div>`;
      countUpStats(strip);
    } catch (_) {
      strip.innerHTML = "";
    }
  }

  // The source/tool picker is deliberately gone: a scan runs every available
  // passive source and every installed tool. This fetch only caches the catalog
  // for the start request, so the operator never has to choose.
  async function loadSources() {
    try {
      const payload = await api("/api/tools");
      const registry = Array.isArray(payload) ? payload : payload.registry || [];
      const passive = Array.isArray(payload) ? [] : payload.passive || [];
      const kali = Array.isArray(payload) ? [] : payload.kali || [];
      const names = (list) => list.map((entry) => (typeof entry === "string" ? entry : entry?.name)).filter(Boolean);
      const available = (list) => list.filter((entry) => entry && entry.available).map((entry) => entry.name);
      state.allSources = names(passive);
      state.allTools = [...available(registry), ...available(kali)];
    } catch (_) {
      state.allSources = state.allSources || [];
      state.allTools = state.allTools || [];
    }
  }

  async function loadTools() {
    try {
      const payload = await api("/api/tools");
      // Shape is {registry, kali, nuclei}; older builds returned a bare array.
      const registry = Array.isArray(payload) ? payload : payload.registry || [];
      const kali = Array.isArray(payload) ? [] : payload.kali || [];
      const nuc = Array.isArray(payload) ? null : payload.nuclei;
      const panel = document.getElementById("tools-panel");
      if (!panel) return;
      const row = (t) => {
        const mark = t.available ? `<span class="ok">ok</span> ${esc(t.path || "")}` : `<span class="err">missing</span>`;
        const elsewhere = t.found_elsewhere ? `<div class="muted">${esc(t.found_elsewhere)}</div>` : "";
        const version = t.version ? `<div class="muted">${esc(t.version)}</div>` : "";
        return `<div><strong>${esc(t.name)}</strong> — ${mark}${version}${elsewhere}</div>`;
      };
      const lines = registry.map(row).join("");
      const kaliBlock = kali.length
        ? `<h2>Kali apt tools</h2>${kali.map(row).join("")}`
        : "";
      const nucleiBlock = nuc
        ? `<h2>Vulnerability scanning</h2>${row(nuc)}`
        : "";
      panel.style.display = "block";
      panel.innerHTML = `<h2>Tools on this machine</h2>${lines}${kaliBlock}${nucleiBlock}`;
    } catch (_) { /* ignore */ }
  }

  async function onStart(e) {
    e.preventDefault();
    const fd = new FormData(e.target);
    if (state.allSources === null || state.allTools === null) await loadSources();
    const splitCSV = (v) => String(v || "").split(",").map(s => s.trim()).filter(Boolean);
    const body = {
      domain: String(fd.get("domain") || "").trim(),
      policy_url: String(fd.get("policy_url") || "").trim(),
      live: fd.get("live") === "1",
      auto_crawl: fd.get("auto_crawl") === "1",
      brute: fd.get("brute") === "1",
      unlimited: fd.get("unlimited") === "1",
      ignore_robots: fd.get("ignore_robots") === "1",
      fetch_external_scripts: fd.get("fetch_external_scripts") === "1",
      archived_bundles: fd.get("archived_bundles") === "1",
      auth_diff: fd.get("auth_diff") === "1",
      verify_secrets: fd.get("verify_secrets") === "1",
      confirm_signals: fd.get("confirm_signals") === "1",
      allowed_external_hosts: splitCSV(fd.get("allowed_external_hosts")),
      schedule_interval_min: parseInt(fd.get("schedule_interval_min") || "0", 10) || 0,
      webhook_url: String(fd.get("webhook_url") || "").trim(),
      dns_resolvers: splitCSV(fd.get("dns_resolvers")),
      probe_ports: splitCSV(fd.get("probe_ports")).map(Number).filter(n => n > 0),
      deep: fd.get("deep") === "1",
      // No picker: every available source and tool runs.
      sources: state.allSources || [],
      tools: state.allTools || [],
      skip_nuclei: fd.has("run_nuclei") ? fd.get("run_nuclei") !== "1" : false,
      stall_pages: parseInt(fd.get("stall_pages") || "0", 10) || 0,
    };

    // Auth config
    const cookies = String(fd.get("auth_cookies") || "").trim();
    const headers = String(fd.get("auth_headers") || "").trim();
    const formUrl = String(fd.get("auth_form_url") || "").trim();
    const formUsername = String(fd.get("auth_form_username") || "").trim();
    const formPassword = String(fd.get("auth_form_password") || "").trim();
    const refreshUrl = String(fd.get("auth_refresh_url") || "").trim();
    const refreshToken = String(fd.get("auth_refresh_token") || "").trim();

    const authConfig = {};
    if (cookies) {
      try { authConfig.cookies = JSON.parse(cookies); } catch { showToast("Invalid cookies JSON", "error"); return; }
    }
    if (headers) {
      try { authConfig.headers = JSON.parse(headers); } catch { showToast("Invalid headers JSON", "error"); return; }
    }
    if (formUrl && formUsername && formPassword) {
      authConfig.form_login = {
        url: formUrl,
        username: formUsername,
        password: formPassword,
        username_field: String(fd.get("auth_form_username_field") || "username"),
        password_field: String(fd.get("auth_form_password_field") || "password"),
        csrf_token: String(fd.get("auth_form_csrf_token") || ""),
        csrf_field: String(fd.get("auth_form_csrf_field") || ""),
        follow_redirects: fd.get("auth_form_follow_redirects") === "1",
        content_type: String(fd.get("auth_form_content_type") || "form"),
        pre_login_url: String(fd.get("auth_form_pre_login_url") || "").trim(),
        csrf_selector: String(fd.get("auth_form_csrf_selector") || "").trim(),
        token_json_path: String(fd.get("auth_form_token_json_path") || "").trim(),
      };
    }
    if (refreshUrl && refreshToken) {
      authConfig.token_refresh = {
        url: refreshUrl,
        refresh_token: refreshToken,
        client_id: String(fd.get("auth_client_id") || ""),
        client_secret: String(fd.get("auth_client_secret") || ""),
        access_token_field: String(fd.get("auth_access_token_field") || "access_token"),
        interval: parseInt(String(fd.get("auth_refresh_interval") || "900")) * 1000,
      };
    }
    if (Object.keys(authConfig).length > 0) {
      body.auth_config = authConfig;
    }

    // Secondary identity only matters when auth-diff is on; it travels as its own
    // Options field so the auth-diff stage can replay both roles.
    if (fd.get("auth_diff") === "1") {
      const sec = {};
      const secCookies = String(fd.get("secondary_auth_cookies") || "").trim();
      const secHeaders = String(fd.get("secondary_auth_headers") || "").trim();
      const secBearer = String(fd.get("secondary_auth_bearer") || "").trim();
      if (secCookies) {
        try { sec.cookies = JSON.parse(secCookies); } catch { showToast("Invalid secondary cookies JSON", "error"); return; }
      }
      if (secHeaders) {
        try { sec.headers = JSON.parse(secHeaders); } catch { showToast("Invalid secondary headers JSON", "error"); return; }
      }
      if (secBearer) sec.bearer_token = secBearer;
      if (Object.keys(sec).length > 0) body.secondary_auth = sec;
    }

    // Nuclei options
    const nucleiConfig = {};
    if (splitCSV(fd.get("nuclei_severities")).length) nucleiConfig.severities = splitCSV(fd.get("nuclei_severities"));
    if (splitCSV(fd.get("nuclei_tags")).length) nucleiConfig.tags = splitCSV(fd.get("nuclei_tags"));
    if (splitCSV(fd.get("nuclei_exclude_tags")).length) nucleiConfig.exclude_tags = splitCSV(fd.get("nuclei_exclude_tags"));
    const nucNum = (name) => parseInt(String(fd.get(name) || "0"));
    if (nucNum("nuclei_concurrency") > 0) nucleiConfig.concurrency = nucNum("nuclei_concurrency");
    if (nucNum("nuclei_rate_limit") > 0) nucleiConfig.rate_limit = nucNum("nuclei_rate_limit");
    if (nucNum("nuclei_timeout") > 0) nucleiConfig.timeout = nucNum("nuclei_timeout");
    if (nucNum("nuclei_retries") >= 0 && String(fd.get("nuclei_retries") || "").trim() !== "") nucleiConfig.retries = nucNum("nuclei_retries");
    const nucTemplates = String(fd.get("nuclei_templates_dir") || "").trim();
    if (nucTemplates) nucleiConfig.templates_dir = nucTemplates;
    const nucProxy = String(fd.get("nuclei_proxy_url") || "").trim();
    if (nucProxy) nucleiConfig.proxy_url = nucProxy;
    if (Object.keys(nucleiConfig).length > 0) {
      body.nuclei = nucleiConfig;
    }

    if (!body.domain) return;
    const btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    btn.textContent = "Starting…";
    try {
      const res = await api("/api/scans", {
        method: "POST",
        body: JSON.stringify(body),
        headers: { "X-JSSCAN-Auto-Policy": "1" },
      });
      location.hash = `#/scan/${res.id}`;
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Start scan";
      showToast(err.message || String(err), "error");
    }
  }

  // A scan that is still in flight shows what it is doing, not just its status: the list
  // endpoint carries the last progress frame (stage, percent, message). Pipeline order:
  // enumerate → probe → crawl (→ nuclei) → done.
  const ACTIVE_STATUS = new Set(["queued", "enumerating", "probing", "crawling"]);
  // A running scan whose stored progress snapshot has not moved for this long is
  // stalled, not busy. The status field keeps saying "crawling" until something
  // transitions it, so the age is the only honest liveness signal a wedged stage
  // leaves behind (a crawl can block in a call the context cancel never reaches).
  const STALL_MIN = 3;
  function progressAgeMin(scan) {
    if (!scan || !scan.progress_at) return 0;
    const t = Date.parse(scan.progress_at);
    if (!Number.isFinite(t)) return 0;
    return (Date.now() - t) / 60000;
  }
  function statusText(scan) {
    if (scan.status === "queued") return "queued";
    if (!ACTIVE_STATUS.has(scan.status)) return String(scan.status || "");
    const p = scan.progress || {};
    const stage = p.stage || scan.status;
    const base = Number.isFinite(p.pct) ? `running · ${stage} ${p.pct}%` : `running · ${stage}`;
    const age = progressAgeMin(scan);
    return age >= STALL_MIN ? `${base} · no progress ${Math.round(age)}m` : base;
  }
  // Rendered under the progress bar on the scan and URI pages. It names the
  // likely cause and the remedy (stop, then resume from persisted hosts/URLs)
  // instead of leaving a frozen bar looking live.
  function stallNotice(scan) {
    if (!scan || !ACTIVE_STATUS.has(scan.status)) return "";
    const age = progressAgeMin(scan);
    if (age < STALL_MIN) return "";
    return `<p class="err">No progress for ${Math.round(age)} minute(s) — the ${esc(scan.status)} worker may have been lost, for example by a server restart. Stop the run, then Resume; hosts and URLs are kept.</p>`;
  }
  // The history poll refreshes only the status cells; a full re-render happens when the
  // set of in-flight scans changes (or when the user acts). Module-level so navigating
  // away cancels it.
  let historyTimer = null;
  function stopHistoryPoll() { if (historyTimer) { clearInterval(historyTimer); historyTimer = null; } }

  async function renderHistory() {
    closeES();
    stopHistoryPoll();
    app.innerHTML = `<section class="panel"><h2>History</h2><div class="muted">Loading…</div></section>`;
    try {
      const list = await api("/api/scans");
      if (hashParts()[0] !== "history") return;
      if (!list.length) {
        app.innerHTML = `<section class="panel"><h2>History</h2><p class="muted">No scans yet.</p><a class="btn" href="#/scan">New scan</a></section>`;
        return;
      }
      // Drop ids that no longer exist so a stale selection cannot delete the wrong scan.
      const live = new Set(list.map((s) => s.id));
      for (const id of [...state.selectedScans]) if (!live.has(id)) state.selectedScans.delete(id);

      const selected = state.selectedScans.size;
      // Diffing two runs of different domains is meaningless — the diff joins on host and
      // URL, so a cross-domain pair would report every single row as both added and
      // removed. The button only lights up for a same-domain pair.
      const selectedRows = () => [...state.selectedScans].map((sid) => list.find((s) => s.id === sid)).filter(Boolean);
      const comparablePair = () => {
        const rows = selectedRows();
        return rows.length === 2 && rows[0].domain === rows[1].domain ? rows : null;
      };
      const refreshCompareButton = () => {
        const btn = document.getElementById("compare-selected");
        if (!btn) return;
        const rows = selectedRows();
        const sameDomain = rows.length === 2 && rows[0].domain === rows[1].domain;
        btn.disabled = !sameDomain;
        btn.title = rows.length !== 2
          ? "Select exactly two runs to diff them (newer against older)"
          : (sameDomain ? "Diff these two runs (newer against older)" : "Both runs must be for the same domain");
      };
      const pair = comparablePair();
      const compareTitle = selected !== 2
        ? "Select exactly two runs to diff them (newer against older)"
        : (pair ? "Diff these two runs (newer against older)" : "Both runs must be for the same domain");
      app.innerHTML = `<section class="panel">
        <h2>History</h2>
        <div class="actions" style="margin-bottom:0.75rem">
          <label class="check"><input type="checkbox" id="select-all-scans"${selected === list.length ? " checked" : ""}> Select all</label>
          <button type="button" class="secondary" id="compare-selected"${pair ? "" : " disabled"} title="${compareTitle}">Compare (2)</button>
          <button type="button" class="danger" id="delete-selected"${selected ? "" : " disabled"}>Delete selected${selected ? ` (${selected})` : ""}</button>
          <span class="muted">${list.length} scan(s)</span>
        </div>
        <div class="list">${list.map((s) => `
        <div class="history-row">
          <input type="checkbox" class="scan-check" data-id="${esc(s.id)}"${state.selectedScans.has(s.id) ? " checked" : ""} aria-label="Select scan ${esc(s.domain)}">
          <a href="#/scan/${esc(s.id)}">
            <div>
              <div class="domain">${esc(s.domain)}</div>
              <div class="meta"><span class="scan-status" data-scan="${esc(s.id)}"${s.progress && s.progress.message ? ` title="${esc(s.progress.message)}"` : ""}>${esc(statusText(s))}</span> · names ${fmtNum(s.name_count)} · alive ${fmtNum(s.alive_count)}${scheduleBadge(s)}</div>
            </div>
            <div class="meta">${esc(fmtTime(s.created_at))}</div>
          </a>
          <button type="button" class="btn secondary rescan-btn" data-id="${esc(s.id)}" title="Re-run subdomain + URI scan and merge new data">Scan again</button>
          <button type="button" class="btn danger delete-btn" data-id="${esc(s.id)}" title="Delete scan and all its data">Delete</button>
        </div>`).join("")}</div></section>`;

      document.querySelectorAll(".scan-check").forEach((box) => {
        box.addEventListener("change", () => {
          const id = box.getAttribute("data-id");
          if (box.checked) state.selectedScans.add(id);
          else state.selectedScans.delete(id);
          const n = state.selectedScans.size;
          const action = document.getElementById("delete-selected");
          if (action) {
            action.disabled = n === 0;
            action.textContent = n ? `Delete selected (${n})` : "Delete selected";
          }
          refreshCompareButton();
          const all = document.getElementById("select-all-scans");
          if (all) all.checked = n === list.length;
        });
      });
      document.getElementById("compare-selected")?.addEventListener("click", () => {
        const ids = [...state.selectedScans];
        if (ids.length !== 2) {
          showToast("Select exactly two runs to compare", "error");
          return;
        }
        const rows = comparablePair();
        if (!rows) {
          showToast("Both runs must be for the same domain", "error");
          return;
        }
        // Newer scan is the subject; older one is the baseline.
        const [older, newer] = rows.slice().sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
        location.hash = `#/scan/${newer.id}/diff?other=${older.id}`;
      });
      document.getElementById("select-all-scans")?.addEventListener("change", (e) => {
        for (const s of list) {
          if (e.target.checked) state.selectedScans.add(s.id);
          else state.selectedScans.delete(s.id);
        }
        renderHistory();
      });
      document.getElementById("delete-selected")?.addEventListener("click", async (e) => {
        const ids = [...state.selectedScans];
        if (!ids.length) return;
        if (!(await uiConfirm(`Delete ${ids.length} scan(s)?`, "Every host, URL, secret and finding stored for the selected run(s) is removed permanently."))) return;
        e.target.disabled = true;
        e.target.textContent = "Deleting…";
        try {
          const res = await api("/api/scans/delete", { method: "POST", body: JSON.stringify({ ids }) });
          for (const id of res.deleted || []) state.selectedScans.delete(id);
          const skipped = Object.keys(res.skipped || {});
          if (skipped.length) {
            showToast(`Deleted ${(res.deleted || []).length}, skipped ${skipped.length} (${skipped.join(", ")})`, "error");
          } else {
            showToast(`Deleted ${(res.deleted || []).length} scan(s)`, "info");
          }
        } catch (err) {
          showToast(err.message || String(err), "error");
        }
        renderHistory();
      });

      document.querySelectorAll(".rescan-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-id");
          btn.disabled = true;
          btn.textContent = "Rescanning…";
          try {
            await api(`/api/scans/${id}/rescan`, { method: "POST", body: "{}" });
            showToast("Rescan started", "info");
            renderHistory();
          } catch (err) {
            showToast(err.message || String(err), "error");
            btn.disabled = false;
            btn.textContent = "Scan again";
          }
        });
      });
      document.querySelectorAll(".delete-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.getAttribute("data-id");
          if (!(await uiConfirm("Delete this scan?", "Every host, URL, secret and finding stored for this run is removed permanently."))) return;
          btn.disabled = true;
          btn.textContent = "Deleting…";
          try {
            await api(`/api/scans/${id}`, { method: "DELETE" });
            showToast("Scan deleted", "info");
            state.selectedScans.delete(id);
            renderHistory();
          } catch (err) {
            showToast(err.message || String(err), "error");
            btn.disabled = false;
            btn.textContent = "Delete";
          }
        });
      });

      // While anything on this page is still in flight, refresh the status cells every
      // 5s from the list endpoint. A full re-render happens only when the set of
      // in-flight scans changes — the rest of a row, the selection and the buttons are
      // stable.
      const activeIds = new Set(list.filter((s) => ACTIVE_STATUS.has(s.status)).map((s) => s.id));
      if (activeIds.size) {
        historyTimer = setInterval(async () => {
          if (hashParts()[0] !== "history") { stopHistoryPoll(); return; }
          let fresh;
          try { fresh = await api("/api/scans"); } catch { return; }
          if (hashParts()[0] !== "history") { stopHistoryPoll(); return; }
          const freshActive = new Set(fresh.filter((s) => ACTIVE_STATUS.has(s.status)).map((s) => s.id));
          if (freshActive.size !== activeIds.size || [...activeIds].some((id) => !freshActive.has(id))) {
            renderHistory();
            return;
          }
          for (const s of fresh) {
            const cell = document.querySelector(`.scan-status[data-scan="${s.id}"]`);
            if (!cell) continue;
            cell.textContent = statusText(s);
            const msg = (s.progress || {}).message;
            if (msg) cell.title = msg;
          }
        }, 5000);
      }
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>History</h2><p class="err">${esc(err.message)}</p></section>`;
    }
  }

  // ---- Agent activity (Pi harness telemetry) ------------------------------
  //
  // The Pi extension posts a heartbeat every 10 s plus one event per notable
  // action: the operator's prompt, jsscan tool calls (with duration), gate
  // blocks, policy loads, arming and scan starts. The header pill is global;
  // this page is the full log with a live/pause toggle.

  const AGENT_GROUPS = {
    session: "session",
    prompt: "prompt",
    tool_ok: "tool",
    tool_err: "tool",
    block: "block",
    policy: "policy",
    policy_err: "policy",
    arm: "arm",
    scan_start: "scan",
  };
  const AGENT_GROUP_LABELS = {
    all: "everything",
    session: "session lifecycle",
    prompt: "prompts",
    tool: "tool calls",
    block: "gate blocks",
    policy: "policy loads",
    arm: "scan-start arming",
    scan: "scan starts",
  };

  function agentGroup(kind) { return AGENT_GROUPS[kind] || "other"; }

  function agentKindLabel(kind) {
    if (kind === "tool_ok") return "tool ok";
    if (kind === "tool_err") return "tool error";
    if (kind === "policy_err") return "policy error";
    return kind;
  }

  function agentAge(sec) {
    const s = Math.max(0, Math.round(Number(sec) || 0));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  }

  // applyAgentPill paints the header pill from a /api/agent/state payload.
  function applyAgentPill(st) {
    const pill = document.getElementById("agent-pill");
    const text = document.getElementById("agent-pill-text");
    if (!pill || !text) return;
    let cls = "top-status agent-pill";
    let label;
    if (st.connected) {
      cls += st.busy ? " on busy" : " on";
      label = st.busy ? "Pi: working…" : "Pi: active";
      if (st.armed && st.armed_seconds_left > 0) {
        label += ` · armed ${Math.max(1, Math.ceil(st.armed_seconds_left / 60))}m`;
      } else if (!st.policy_loaded) {
        label += " · no policy";
      } else if (!st.allow_scan_start) {
        label += " · read-only";
      }
    } else {
      label = st.last_seen ? "Pi: offline" : "Pi: no session";
    }
    text.textContent = label;
    pill.className = cls;
    const bits = [];
    if (st.session_id) bits.push(`session ${st.session_id}`);
    bits.push(st.policy_loaded ? `policy ${st.policy_hash} (${st.policy_domain})` : "no policy loaded");
    if (st.last_seen) bits.push(`last heartbeat ${agentAge(st.last_seen_sec_ago)} ago`);
    bits.push("click for the live agent log");
    pill.title = bits.join(" · ");
  }

  async function refreshAgentPill() {
    let st;
    try { st = await api("/api/agent/state"); } catch { return; }
    applyAgentPill(st);
  }

  let agentTimer = null;
  function stopAgentPoll() { if (agentTimer) { clearInterval(agentTimer); agentTimer = null; } }

  async function renderAgent() {
    closeES();
    stopHistoryPoll();
    stopAgentPoll();
    app.innerHTML = `<section class="panel"><h2>Agent activity</h2><div class="muted">Loading…</div></section>`;
    let st = null;
    let events = [];
    let logSig = "";

    function stateHTML() {
      if (!st || (!st.session_id && !st.last_seen)) {
        return `<p class="muted">No Pi session has checked in. Start Pi in this repository — the harness extension reports its session, prompts, tool calls and gate decisions here automatically. <code>JSSCAN_AGENT_LOG=0</code> turns that off.</p>`;
      }
      const live = st.connected
        ? `<span class="live-dot"></span> active · last heartbeat ${esc(agentAge(st.last_seen_sec_ago))} ago`
        : `<span class="agent-dot"></span> offline · last heartbeat ${esc(agentAge(st.last_seen_sec_ago))} ago`;
      const policy = st.policy_loaded
        ? `<b>${esc(st.policy_hash || "?")}</b> · ${esc(st.policy_domain || "?")}
           <div class="muted">${esc(st.manual_only ? "manual only" : "agent may triage")} · ${
             st.allow_scan_start
               ? (st.armed
                   ? `<span class="ok">scan start armed ~${Math.max(1, Math.ceil(st.armed_seconds_left / 60))} min</span>`
                   : "scan start not armed")
               : "scan start not allowed"
           }</div>`
        : `<span class="warn">no policy loaded</span> — jsscan tools are blocked`;
      const scope = st.policy_loaded
        ? `<div>in: ${esc((st.scope_in || []).join(", ") || "(none)")}</div>
           <div>out: ${esc((st.scope_out || []).join(", ") || "(none)")}</div>`
        : `<span class="muted">—</span>`;
      return `<div class="agent-state">
        <div class="agent-cell"><div class="muted">connection</div><div>${live}</div></div>
        <div class="agent-cell"><div class="muted">session</div><div><code>${esc(st.session_id || "?")}</code> · ${st.busy ? "working…" : "idle"}</div></div>
        <div class="agent-cell"><div class="muted">policy</div><div>${policy}</div></div>
        <div class="agent-cell"><div class="muted">scope</div><div>${scope}</div></div>
        ${st.cwd ? `<div class="agent-cell"><div class="muted">cwd</div><div><code>${esc(st.cwd)}</code></div></div>` : ""}
      </div>`;
    }

    function logHTML() {
      const visible = events
        .filter((e) => state.agentKind === "all" || agentGroup(e.kind) === state.agentKind)
        .slice()
        .reverse(); // newest first
      if (!visible.length) {
        return `<p class="muted">${events.length ? "No events match this filter." : "No agent events yet."}</p>`;
      }
      return visible.map((e) => {
        const group = agentGroup(e.kind);
        let detail = "";
        try { detail = e.data && Object.keys(e.data).length ? JSON.stringify(e.data) : ""; } catch { detail = ""; }
        return `<div class="agent-ev">
          <time class="agent-ev-ts" title="${esc(fmtTime(e.ts))}">${esc(fmtClock(e.ts))}</time>
          <span class="agent-kind ${esc(group)}">${esc(agentKindLabel(e.kind))}</span>
          <span class="agent-ev-msg"${detail ? ` title="${esc(detail.slice(0, 400))}"` : ""}>${esc(e.msg)}</span>
        </div>`;
      }).join("");
    }

    function modelCardHTML() {
      const sel = state.agentModel && state.agentModel.selection;
      if (!sel) return "";
      const providers = sel.providers || [];
      const p = providers.find((x) => x.id === sel.provider) || {};
      const local = !!sel.local;
      return `
        <details class="param-section" id="agent-model" style="margin-bottom:12px">
          <summary><strong>Model</strong> <span class="muted">${esc(sel.provider || "—")} · ${esc(sel.model || "—")}</span>
            ${local ? `<span class="badge sev-low">local</span>` : `<span class="badge sev-medium">remote</span>`}</summary>
          <div class="muted" style="margin:.5rem 0">
            ${esc(p.note || "")}
            ${!local ? `<br><span class="warn">Tool results — including verbatim credentials — go to this provider.</span>` : ""}
          </div>
          <div class="actions" style="align-items:flex-end;gap:.6rem;flex-wrap:wrap">
            <label class="muted">provider
              <select id="model-provider">
                ${providers.map((x) => `<option value="${esc(x.id)}"${x.id === sel.provider ? " selected" : ""}>${esc(x.name)}${x.local ? " — local" : ""}</option>`).join("")}
              </select>
            </label>
            <label class="muted">model
              <input id="model-id" list="model-list" value="${esc(sel.model || "")}" placeholder="model id" style="min-width:18rem" />
              <datalist id="model-list"></datalist>
            </label>
            <label class="muted">api key
              <input id="model-key" type="password" placeholder="${sel.has_key ? "stored — leave blank to keep" : "not set"}" style="min-width:12rem" />
            </label>
            <button type="button" id="model-apply">Apply</button>
            <button type="button" class="secondary" id="model-refresh">List models</button>
          </div>
          <div id="model-status" class="muted" style="margin-top:.5rem"></div>
        </details>`;
    }

    // The model selection is read once per visit, before the page is painted:
    // it is the operator's setting, not a live signal, and reading it on every
    // poll would ask the dashboard for a file read every two seconds.
    try {
      state.agentModel = await api("/api/agent/model");
    } catch {
      // The card is optional: an older dashboard has no such endpoint.
    }

    app.innerHTML = `<section class="panel">
      <h2>Agent activity</h2>
      <div id="agent-state" class="muted">Loading…</div>
      ${modelCardHTML()}
      <div class="agent-toolbar">
        <button type="button" class="secondary" id="agent-live"></button>
        <label class="muted">show
          <select id="agent-kind">${Object.entries(AGENT_GROUP_LABELS)
            .map(([v, l]) => `<option value="${v}"${state.agentKind === v ? " selected" : ""}>${l}</option>`)
            .join("")}</select>
        </label>
        <span class="muted" id="agent-count"></span>
        <button type="button" class="danger" id="agent-clear">Clear log</button>
      </div>
      <div class="agent-log" id="agent-log"><p class="muted">Loading…</p></div>
    </section>`;

    // The model switch: list the provider's models, then apply the choice.
    const modelStatus = (msg, cls) => {
      const el = document.getElementById("model-status");
      if (el) el.innerHTML = msg ? `<span class="${cls || "muted"}">${esc(msg)}</span>` : "";
    };
    const loadModels = async (provider) => {
      modelStatus("asking " + provider + " for its models…");
      try {
        const res = await api(`/api/agent/model?models=1&provider=${encodeURIComponent(provider)}`);
        const list = res.models || [];
        const dl = document.getElementById("model-list");
        if (dl) {
          dl.innerHTML = list.map((m) => {
            const bits = [m.id];
            if (m.free) bits.push("free");
            if (m.size_mb) bits.push(Math.round(m.size_mb) + " MB");
            if (m.details) bits.push(m.details);
            return `<option value="${esc(m.id)}">${esc(bits.join(" · "))}</option>`;
          }).join("");
        }
        if (res.models_error) modelStatus(res.models_error, "err");
        else modelStatus(`${list.length} model(s) from ${provider}`);
      } catch (e) {
        modelStatus(String(e.message || e), "err");
      }
    };
    const providerSel = document.getElementById("model-provider");
    if (providerSel) {
      providerSel.addEventListener("change", () => loadModels(providerSel.value));
    }
    const refreshBtn = document.getElementById("model-refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => loadModels(providerSel ? providerSel.value : ""));
    }
    const applyBtn = document.getElementById("model-apply");
    if (applyBtn) {
      applyBtn.addEventListener("click", async () => {
        const provider = providerSel ? providerSel.value : "";
        const model = (document.getElementById("model-id") || {}).value || "";
        const key = (document.getElementById("model-key") || {}).value || "";
        modelStatus("applying…");
        try {
          const res = await api("/api/agent/model", {
            method: "POST",
            body: JSON.stringify({ provider, model: model.trim(), api_key: key.trim() }),
          });
          state.agentModel = res;
          modelStatus(
            `now ${res.selection?.provider} / ${res.selection?.model}` +
            (res.restarted ? " — the supervised session was restarted" : " — the next session will use it"),
            "ok"
          );
          await renderAgent();
        } catch (e) {
          modelStatus(String(e.message || e), "err");
        }
      });
    }

    const paintLive = () => {
      const b = document.getElementById("agent-live");
      if (b) b.textContent = state.agentPaused ? "Resume live" : "Pause live";
    };
    function paint(forceLog) {
      if (hashParts()[0] !== "agent") return;
      const se = document.getElementById("agent-state");
      if (se) se.innerHTML = stateHTML();
      paintLive();
      const count = document.getElementById("agent-count");
      if (count) count.textContent = `${events.length} recent event(s)`;
      const sig = `${state.agentKind}|${events.length}|${events.length ? events[events.length - 1].id : 0}`;
      if (forceLog || sig !== logSig) {
        logSig = sig;
        const el = document.getElementById("agent-log");
        if (el) el.innerHTML = logHTML();
      }
    }

    const poll = async () => {
      if (hashParts()[0] !== "agent") { stopAgentPoll(); return; }
      let nextState;
      let nextEvents;
      try {
        [nextState, nextEvents] = await Promise.all([
          api("/api/agent/state"),
          api("/api/agent/events?limit=250"),
        ]);
      } catch {
        return; // dashboard restart mid-poll: the next tick retries
      }
      if (hashParts()[0] !== "agent") { stopAgentPoll(); return; }
      st = nextState;
      events = Array.isArray(nextEvents) ? nextEvents : [];
      applyAgentPill(st);
      paint();
    };

    document.getElementById("agent-live").addEventListener("click", () => {
      state.agentPaused = !state.agentPaused;
      paintLive();
      if (!state.agentPaused) poll();
    });
    document.getElementById("agent-kind").addEventListener("change", (e) => {
      state.agentKind = e.target.value;
      paint(true);
    });
    document.getElementById("agent-clear").addEventListener("click", async () => {
      if (!(await uiConfirm("Clear the agent log?", "Every recorded prompt, tool call, gate block and policy event is removed. Scans are untouched."))) return;
      try {
        const r = await api("/api/agent/events", { method: "DELETE" });
        events = [];
        showToast(`Cleared ${r.deleted ?? 0} agent event(s)`, "info");
        paint(true);
      } catch (err) {
        showToast(err.message || String(err), "error");
      }
    });

    await poll();
    agentTimer = setInterval(() => { if (!state.agentPaused) poll(); }, 2000);
  }

  async function renderScan(id) {
    state.filter = "all";
    state.scanWarnings = [];
    state.evidenceData = null;
    state.evidenceSource = "all";
    state.evidenceUseAuth = false;
    state.evidenceBearer = "";
    closeES();
    app.innerHTML = `<section class="panel"><h2>Scan</h2><div class="muted">Loading…</div></section>`;
    try {
      let scan = await api(`/api/scans/${id}`);
      if (!sseViewMatches(id, "hosts")) return;
      // Compare candidates: same domain, different run. Kept on state so later
      // re-paints (exclusions, stop/resume) can still render the picker.
      // Only this target's other runs can be compared; ask the server for them
      // instead of pulling the whole estate and filtering here.
      const all = await api(`/api/scans?domain=${encodeURIComponent(scan.domain)}`).catch(() => []);
      if (!sseViewMatches(id, "hosts")) return;
      state.compareOptions = (all || [])
        .filter((s) => s.id !== scan.id && s.domain === scan.domain)
        .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
      paintScan(scan);
      if (!isTerminal(scan.status)) {
        watchEvents(id, "hosts", async () => {
          scan = await api(`/api/scans/${id}`);
          paintScan(scan);
        });
      }
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>Scan</h2><p class="err">${esc(err.message)}</p></section>`;
    }
  }

  async function renderURIs(id) {
    state.urlFilter = "in_scope";
    state.urlPage = 0;
    closeES();
    app.innerHTML = `<section class="panel"><h2>URI crawl</h2><div class="muted">Loading…</div></section>`;
    try {
      let scan = await api(`/api/scans/${id}`);
      if (!sseViewMatches(id, "urls")) return;
      await refreshURIs(scan);
      if (scan.status === "crawling") {
        watchEvents(id, "urls", async () => {
          scan = await api(`/api/scans/${id}`);
          await refreshURIs(scan);
        });
      }
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>URI crawl</h2><p class="err">${esc(err.message)}</p></section>`;
    }
  }

  function paintScan(scan) {
    state.currentScan = scan;
    // Row tables (/secrets, /hosts, /params) are fetched once and cached for the
    // visit. During a live crawl the shell's rollups keep rising; if the operator
    // opened Secrets while only one finding existed, the cache stayed at that
    // partial load forever while the summary claimed hundreds. Drop a stale
    // cache so the open tab refetches on the next paint.
    if (state.rowsCache.id === scan.id) {
      const secretRows = scan.secret_rollup?.rows;
      if (
        state.rowsCache.secrets &&
        typeof secretRows === "number" &&
        state.rowsCache.secrets.length !== secretRows
      ) {
        state.rowsCache.secrets = null;
      }
      const hostTotal = scan.host_summary?.total;
      if (
        state.rowsCache.hosts &&
        typeof hostTotal === "number" &&
        state.rowsCache.hosts.length !== hostTotal
      ) {
        state.rowsCache.hosts = null;
      }
      const badgeParams = state.rowsCache.badges?.params;
      if (
        state.rowsCache.params &&
        typeof badgeParams === "number" &&
        state.rowsCache.params.length !== badgeParams
      ) {
        state.rowsCache.params = null;
      }
    }
    // The Parameters badge needs a separate read (see loadBadges); fire it once
    // per scan visit, and the repaint fills the number in.
    loadBadges(scan);
    const liveCounts = scan.live?.counts || {};
    const enumCounts = scan.enum?.counts || {};
    const scope = scan.scope || {};
    const hosts = scan.hosts || [];
    const excluded = scan.excluded || [];
    const inScopeAlive = scope.alive_in_scope ?? hosts.filter((h) => h.status === "alive" && !h.out_of_scope).length;
    const running = scan.status === "queued" || scan.status === "enumerating" ||
      scan.status === "probing" || scan.status === "crawling";
    const interrupted = (scan.status === "error" || scan.status === "stopped") &&
      (scan.error || "").startsWith("interrupted by server restart");
    const canResume = ((scan.status === "stopped" || scan.status === "cancelled") &&
      scan.stopped_stage && scan.stopped_stage !== "crawling") || interrupted;
    const canRescan = isTerminal(scan.status);
    const canOpenURI = inScopeAlive > 0 && (scan.status === "done" || scan.status === "stopped" ||
      scan.status === "cancelled" || scan.status === "error" || scan.status === "crawling");
    const stageHint = scan.stopped_stage ? ` · stopped at ${esc(scan.stopped_stage)}` : "";
    // A stopped scan may have params/secrets without a crawl summary. Gate the tabs
    // on any stored evidence, not on crawl_json alone.
    const hasStoredRows = !!(scan.crawl || (scan.urls || []).length ||
      scan.host_summary?.total || (scan.hosts || []).length);

    // Warnings that must survive a repaint: those recorded live from the stream, plus
    // the persisted progress frame — so reloading a finished scan still shows the banner.
    const scanWarnings = (state.scanWarnings || []).slice();
    const progMsg = scan.progress?.message || "";
    if (scan.progress?.stage === "nuclei" && /not found/i.test(progMsg) && !scanWarnings.includes(progMsg)) {
      scanWarnings.push(progMsg);
    }

    // Determine active tab
    const activeTab = state.scanTab || "hosts";

    app.innerHTML = `
      <section class="panel">
        <h2>${esc(scan.domain)} ${scheduleBadge(scan)}</h2>
        <div class="muted">status: <strong>${esc(scan.status)}</strong> · id ${esc(scan.id)}${stageHint}</div>
        ${scheduleControl(scan)}
        <div class="progress ${progressMode(scan.status)}${ACTIVE_STATUS.has(scan.status) && progressAgeMin(scan) > 1 ? " progress-stalled" : ""}"><i id="bar" style="width:${scan.progress?.pct ?? progressWidth(scan.status)}%"></i></div>
        <div id="progress-msg" class="muted">${esc(scan.progress?.message || "")}</div>
        ${stallNotice(scan)}
        ${scan.error ? `<p class="err">${esc(scan.error)}</p>` : ""}
        <div class="counts">
          <span>unique <strong>${enumCounts.unique ?? scan.name_count ?? (scan.names || []).length}</strong></span>
          ${enumCounts.confirmed !== undefined ? `<span>confirmed <strong>${enumCounts.confirmed}</strong></span>` : ""}
          ${enumCounts.sole !== undefined ? `<span>sole <strong>${enumCounts.sole}</strong></span>` : ""}
          ${enumCounts.resolves !== undefined ? `<span>resolve <strong>${enumCounts.resolves}</strong>${enumCounts.not_resolves ? ` (${enumCounts.not_resolves} do not)` : ""}</span>` : ""}
          ${enumCounts.in_scope !== undefined ? `<span>in scope <strong>${enumCounts.in_scope}</strong></span>` : ""}
          ${enumCounts.out_of_scope ? `<span>out of scope <strong>${enumCounts.out_of_scope}</strong></span>` : ""}
          ${enumCounts.confirmed_in_scope !== undefined ? `<span>confirmed in scope <strong>${enumCounts.confirmed_in_scope}</strong></span>` : ""}
          ${enumCounts.sole_in_scope !== undefined ? `<span>sole in scope <strong>${enumCounts.sole_in_scope}</strong></span>` : ""}
          ${enumCounts.dropped_unresolvable ? `<span>dropped <strong>${enumCounts.dropped_unresolvable}</strong></span>` : ""}
          <span>alive <strong>${liveCounts.alive ?? countStatus(hosts, "alive")}</strong></span>
          <span>in-scope <strong>${scope.alive_in_scope ?? "—"}</strong></span>
          <span>oos alive <strong>${scope.alive_out_of_scope ?? 0}</strong></span>
          <span>dead <strong>${liveCounts.dead ?? countStatus(hosts, "dead")}</strong></span>
          <span>no_http <strong>${liveCounts.no_http ?? countStatus(hosts, "no_http")}</strong></span>
          <span>dangling <strong>${liveCounts.dangling ?? countStatus(hosts, "dangling")}</strong></span>
          <span>dns_only <strong>${liveCounts.dns_only ?? countStatus(hosts, "dns_only")}</strong></span>
        </div>
        <div class="actions">
          ${canOpenURI ? `<a class="btn" href="#/scan/${esc(scan.id)}/urls">URI crawl →</a>` : ""}
          ${running ? `<button type="button" class="secondary" id="stop-btn">Stop</button>` : ""}
          ${canResume ? `<button type="button" id="resume-btn">Resume</button>` : ""}
          ${canRescan ? `<button type="button" id="rescan-btn" class="secondary" title="Re-run subdomain + URI scan and merge new data">Scan again</button>` : ""}
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/stream">Stream</a>
          <a class="btn secondary" href="#/scan/${esc(scan.id)}/authdiff" title="Opt-in differential replay results (potential broken access control)">Auth diff</a>
          <a class="btn secondary" href="#/scan/${esc(scan.id)}/signals" title="Passive findings — headers, cookies, DOM sinks, exposed files, API specs — plus anything the opt-in confirmation pass proved.">Signals</a>
          <button type="button" class="secondary" id="replay-btn" title="Send verified routes and request skeletons through a local HTTP proxy you control (httpx, Burp, mitmproxy…). Loopback addresses only.">Proxy replay</button>
          <button type="button" class="secondary" id="render-btn"${inScopeAlive ? "" : ` disabled title="No in-scope alive host to render"`} title="${inScopeAlive ? "Build the DOM a headless browser would build for up to 10 in-scope hosts and store the URLs it names. The browser fetches the page's own subresources at a rate the crawl's limiter never sees, so this is a manual action." : "No in-scope alive host to render"}">Render DOM</button>
          ${(state.compareOptions || []).length ? `<label class="export-picker">
            <span class="muted">Compare…</span>
            <select id="compare-select" aria-label="Compare with another scan of this domain">
              <option value="">pick a run</option>
              ${state.compareOptions.map((o) => `<option value="${esc(o.id)}">${esc(fmtTime(o.created_at))} · ${esc(o.status)}</option>`).join("")}
            </select>
          </label>` : ""}
          <label class="export-picker">
            <span class="muted">Export</span>
            <select id="export-select" aria-label="Export scan data">
              <option value="">Choose format…</option>
              <option value="json">JSON</option>
              <option value="names">Names</option>
              <option value="alive">In-scope alive</option>
              <option value="alive-all">All alive</option>
              <option value="excluded">Excluded</option>
              <option value="urls">In-scope URLs</option>
              <option value="urls-all">All URLs</option>
              <option value="js">In-scope JS</option>
              <option value="routes">JS route candidates</option>
              <option value="takeovers">Subdomain takeovers</option>
              <option value="cnames">CNAME records</option>
              <option value="params">All parameters</option>
              <option value="params-wordlist">Parameter wordlist</option>
              <option value="skeletons">Request skeletons</option>
              <option value="openapi">OpenAPI 3.0</option>
              <option value="postman">Postman collection (v2.1)</option>
              <option value="routes-verified">Verified routes</option>
              <option value="secrets">All secrets (plain text, unmasked)</option>
              <option value="secrets-high">High-severity secrets</option>
              <option value="secrets-signal">Signal secrets (typed, non-noise)</option>
            </select>
          </label>
          ${canRescan ? `<button type="button" class="danger" id="delete-btn" title="Delete scan and all its data">Delete</button>` : ""}
        </div>
        ${arr(scan.warnings).length ? `<p class="muted">${arr(scan.warnings).map(esc).join(" · ")}</p>` : ""}
        ${scanWarnings.map((w) => `<div class="scan-banner" role="alert"><span aria-hidden="true">⚠</span> ${esc(w)}</div>`).join("")}
        ${enumDroppedNote(scan.enum?.dropped) ? `<div class="scan-banner" role="alert"><span aria-hidden="true">⚠</span> ${esc(enumDroppedNote(scan.enum?.dropped))}</div>` : ""}
        <div class="tabs" id="scan-tabs">
          <button type="button" data-tab="hosts" class="${activeTab === "hosts" ? "active" : ""}">Hosts <span class="badge count">${scan.host_summary?.total ?? (scan.hosts || []).length}</span></button>
          <button type="button" data-tab="params" class="${activeTab === "params" ? "active" : ""}"${hasStoredRows ? "" : " disabled title=\"No stored rows yet\""}>Parameters <span class="badge count">${paramBadge(scan)}</span></button>
          <button type="button" data-tab="secrets" class="${activeTab === "secrets" ? "active" : ""}"${hasStoredRows ? "" : " disabled title=\"No stored rows yet\""}>Secrets <span class="badge count">${secretBadge(scan)}</span></button>
          <button type="button" data-tab="tls" class="${activeTab === "tls" ? "active" : ""}">TLS</button>
          <button type="button" data-tab="nuclei" class="${activeTab === "nuclei" ? "active" : ""}">Nuclei</button>
          <button type="button" data-tab="auth" class="${activeTab === "auth" ? "active" : ""}" title="What authorises testing this domain: security.txt, platform scope dumps, disclose.io registry, own-site disclosure pages">Authorization</button>
          <button type="button" data-tab="evidence" class="${activeTab === "evidence" ? "active" : ""}" title="Independent evidence: OpenAPI/Swagger operations and targeted Wayback historical URLs, with an explicit gated verifier">Evidence <span class="badge count">${state.evidenceData?.summary?.total ?? scan.evidence_count ?? 0}</span></button>
          <button type="button" data-tab="modules" class="${activeTab === "modules" ? "active" : ""}" title="Source-map original identifiers and one-hop webpack export/import bindings">Modules</button>
        </div>
        <div id="tab-content">
          ${renderScanTab(scan, activeTab)}
        </div>
      </section>`;

    document.getElementById("scan-tabs")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-tab]");
      if (!btn) return;
      state.scanTab = btn.getAttribute("data-tab");
      // Paint first: the row tabs draw their loading line (their rows are not
      // in the payload, §3.66), the paint runs, and ensureRows' completion
      // repaints with the rows. Same shape as renderURIs' "Loading…" shell.
      paintScan(scan);
      if (state.scanTab === "params" || state.scanTab === "secrets" || state.scanTab === "modules" || state.scanTab === "hosts" || state.scanTab === "tls") {
        ensureRows(scan, state.scanTab === "modules" ? "sourcenames" : state.scanTab);
        if (state.scanTab === "modules") ensureRows(scan, "moduleexports");
      }
    });
    document.getElementById("tab-content")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-sev]");
      if (!btn) return;
      state.nucleiSeverity = btn.getAttribute("data-sev");
      paintScan(scan);
    });
    document.getElementById("tab-content")?.addEventListener("click", (e) => {
      const methodBtn = e.target.closest("button#param-method-filter");
      if (methodBtn) {
        state.paramVerifiedMethods = !state.paramVerifiedMethods;
        paintScan(scan);
        return;
      }
      const boundBtn = e.target.closest("button[data-pbound]");
      if (boundBtn) {
        state.paramBound = boundBtn.getAttribute("data-pbound");
        paintScan(scan);
        return;
      }
      const kindBtn = e.target.closest("button[data-pkind]");
      if (kindBtn) {
        state.paramKind = kindBtn.getAttribute("data-pkind");
        paintScan(scan);
        return;
      }
      const btn = e.target.closest("button[data-ptype]");
      if (!btn) return;
      state.paramTypeFilter = btn.getAttribute("data-ptype");
      paintScan(scan);
    });
    document.getElementById("tab-content")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-pgroup]");
      if (!btn) return;
      state.paramGroup = btn.getAttribute("data-pgroup");
      paintScan(scan);
    });
    document.getElementById("tab-content")?.addEventListener("click", (e) => {
      const groupBtn = e.target.closest("button[data-sgroup]");
      if (groupBtn) {
        state.secretGroup = groupBtn.getAttribute("data-sgroup") || "row";
        paintScan(scan);
        return;
      }
      const btn = e.target.closest("button[data-ssev]");
      if (!btn) return;
      state.secretSeverity = secretSeverityToggle(state.secretSeverity, btn.getAttribute("data-ssev"));
      paintScan(scan);
    });
    document.getElementById("filters")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-f]");
      if (!btn) return;
      state.filter = btn.getAttribute("data-f");
      paintScan(scan);
    });
    document.getElementById("export-select")?.addEventListener("change", (e) => {
      const format = e.target.value;
      if (!format) return;
      window.location.href = `/api/scans/${scan.id}/export?format=${format}`;
      showToast(`Exporting ${format}...`, "info");
      e.target.value = "";
    });
    wireStopResume(scan, paintScan, "hosts");
    // The authorization tab needs a fetch of its own (it is not part of the
    // scan payload); cached per domain so repaints and SSE updates do not
    // re-run the lookup.
    if (activeTab === "auth") fillAuthPanel(scan.domain, false);
    if (activeTab === "evidence") fillEvidencePanel(scan.id);
    const patchSchedule = async (payload) => {
      try {
        const next = await api(`/api/scans/${scan.id}/schedule`, { method: "PATCH", body: JSON.stringify(payload) });
        paintScan(next);
        const info = scheduleInfo(next);
        showToast(info.mins > 0
          ? (info.paused ? `Monitoring paused (every ${info.mins}m)` : `Monitoring every ${info.mins} minute(s)`)
          : "Monitoring cleared", "info");
      } catch (err) {
        showToast(err.message, "error");
      }
    };
    document.getElementById("schedule-apply")?.addEventListener("click", (e) => {
      const mins = parseInt(document.getElementById("schedule-interval")?.value || "0", 10) || 0;
      if (mins <= 0) {
        showToast("Enter an interval in minutes", "error");
        return;
      }
      // e.currentTarget is only valid while the event is being dispatched, and
      // the schedule is applied after an await — by then the view has been
      // re-rendered and the button is a different element. Hold the reference.
      const btn = e.currentTarget;
      btn.disabled = true;
      patchSchedule({
        schedule_interval_min: mins,
        schedule_paused: false,
        webhook_url: String(document.getElementById("schedule-webhook")?.value || "").trim(),
      }).finally(() => { btn.disabled = false; });
    });
    document.getElementById("schedule-pause")?.addEventListener("click", (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      patchSchedule({ schedule_paused: !scheduleInfo(scan).paused }).finally(() => { btn.disabled = false; });
    });
    document.getElementById("schedule-clear")?.addEventListener("click", (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      patchSchedule({ schedule_interval_min: 0 }).finally(() => { btn.disabled = false; });
    });
    document.getElementById("compare-select")?.addEventListener("change", (e) => {
      const other = e.target.value;
      if (other) location.hash = `#/scan/${scan.id}/diff?other=${other}`;
    });
    document.getElementById("replay-btn")?.addEventListener("click", () => openReplayModal(scan));
    document.getElementById("render-btn")?.addEventListener("click", async (e) => {
      // Capture the element now: the toast below runs after an await, and
      // e.currentTarget is null by then.
      const btn = e.currentTarget;
      const ok = window.confirm(
        "A headless browser will load up to 10 of this scan's in-scope hosts and fetch " +
        "the pages' own subresources (images, fonts, third-party scripts). That is traffic " +
        "the crawl's rate limiter never sees. Continue?");
      if (!ok) return;
      btn.disabled = true;
      btn.textContent = "Rendering…";
      try {
        const res = await api(`/api/scans/${scan.id}/render`, { method: "POST", body: "{}" });
        if (res.browser === "missing") {
          showToast(res.error || "No headless browser found", "error");
        } else {
          const warn = (res.warnings || []).length ? ` · ${(res.warnings || []).join(" · ")}` : "";
          showToast(`Render: ${res.hosts} host(s), ${res.stored} URL row(s)${warn}`, "info");
        }
      } catch (err) {
        showToast(err.message || String(err), "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Render DOM";
      }
    });
    document.getElementById("exclude-btn")?.addEventListener("click", async () => {
      const text = document.getElementById("exclude-text")?.value || "";
      const btn = document.getElementById("exclude-btn");
      btn.disabled = true;
      btn.textContent = "Applying…";
      try {
        const next = await api(`/api/scans/${scan.id}/exclude`, {
          method: "POST",
          body: JSON.stringify({ text }),
        });
        state.filter = "in_scope";
        paintScan(next);
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Remove out of scope";
        showToast(err.message, "error");
      }
    });
    document.getElementById("clear-exclude-btn")?.addEventListener("click", async () => {
      try {
        const next = await api(`/api/scans/${scan.id}/exclude`, { method: "DELETE" });
        state.filter = "all";
        paintScan(next);
        showToast("Exclusions cleared", "info");
      } catch (err) { showToast(err.message, "error"); }
    });
  }

  async function refreshURIs(scan, page = state.urlPage) {
    state.urlPage = page;
    // Every chip is a server-side filter: kind, route-verification state and source
    // (config-probe / ws-discovery) are all applied in SQL before paging, so the page
    // totals and the subdomain paging count what the chip actually selects.
    const params = new URLSearchParams({ offset: String(page * state.urlPageSize), limit: String(state.urlPageSize), filter: state.urlFilter, q: state.urlSearch, group: "host", sort: state.urlSort });
    state.urlPageData = await api(`/api/scans/${scan.id}/urls?${params}`);
    paintURIs(scan, state.urlPageData);
  }

  function paintURIs(scan, pageData) {
    const crawlCounts = scan.crawl?.counts || {};
    const urlScope = scan.url_scope || {};
    const hosts = scan.hosts || [];
    const urls = pageData?.items || [];
    const resultCount = pageData?.total ?? 0;
    const hostExcluded = scan.excluded || [];
    const urlExcluded = scan.url_excluded || [];
    const inScopeAlive = scan.scope?.alive_in_scope ?? hosts.filter((h) => h.status === "alive" && !h.out_of_scope).length;
    // The API filtered server-side before paging, so no second narrowing pass here —
    // re-filtering a page that is already filtered would silently drop rows.
    const filteredURLs = urls;
    const sourceFilterActive = state.urlFilter === "config-probe" || state.urlFilter === "ws-discovery";
    const urlsByHost = new Map();
    for (const u of filteredURLs) {
      const host = u.host || (() => { try { return new URL(u.url).host; } catch { return "unknown host"; } })();
      if (!urlsByHost.has(host)) urlsByHost.set(host, []);
      urlsByHost.get(host).push(u);
    }
    // The API pages in host units, so the offset/limit and the total both count
    // subdomains rather than URL rows.
    const grouped = pageData?.group_by === "host";
    const hostOffset = pageData?.offset ?? 0;
    const pageHosts = urlsByHost.size;
    const hostTotal = grouped ? (pageData.total ?? 0) : 0;
    const lastHostPage = grouped && hostOffset + pageHosts >= hostTotal;
    const crawling = scan.status === "crawling";
    const unlimitedOn = scan.options?.unlimited === true;
    const nucleiOn = scan.options?.skip_nuclei !== true;
    const ignoreRobotsOn = scan.options?.ignore_robots === true;
    const externalScriptsOn = scan.options?.fetch_external_scripts === true;
    const archivedBundlesOn = scan.options?.archived_bundles === true;
    const authDiffOn = scan.options?.auth_diff === true;
    const verifySecretsOn = scan.options?.verify_secrets === true;
    const probeWSOn = scan.options?.probe_websockets === true;
    const confirmSignalsOn = scan.options?.confirm_signals === true;
    const canCrawl = inScopeAlive > 0 && (scan.status === "done" || scan.status === "error" ||
      scan.status === "stopped" || scan.status === "cancelled");
    const canResumeCrawl = (scan.status === "stopped" || scan.status === "cancelled") &&
      (scan.stopped_stage === "crawling" || (urlScope.total || 0) > 0);
    const canClear = !crawling && ((urlScope.total || 0) > 0 || urlExcluded.length > 0 || !!scan.crawl);
    const stageHint = scan.stopped_stage ? ` · stopped at ${esc(scan.stopped_stage)}` : "";

    app.innerHTML = `
      <section class="panel">
        <div class="actions" style="margin-bottom:0.75rem">
          <a class="btn secondary" href="#/scan/${esc(scan.id)}">← Hosts</a>
        </div>
        <h2>URI crawl — ${esc(scan.domain)}</h2>
        <div class="muted">status: <strong>${esc(scan.status)}</strong> · id ${esc(scan.id)}${scan.crawl?.mode ? ` · mode ${esc(scan.crawl.mode)}` : ""}${stageHint}</div>
        <div class="progress ${progressMode(scan.status)}${ACTIVE_STATUS.has(scan.status) && progressAgeMin(scan) > 1 ? " progress-stalled" : ""}"><i id="bar" style="width:${scan.progress?.pct ?? progressWidth(scan.status)}%"></i></div>
        <div id="progress-msg" class="muted">${esc(scan.progress?.message || "")}</div>
        ${stallNotice(scan)}
        ${scan.error ? `<p class="err">${esc(scan.error)}</p>` : ""}
        <div class="counts">
          <span>targets <strong>${inScopeAlive}</strong></span>
          <span>urls <strong>${crawlCounts.urls ?? urlScope.total ?? 0}</strong></span>
          <span>in-scope <strong>${urlScope.in_scope ?? urls.filter((u) => !u.out_of_scope).length}</strong></span>
          <span>oos <strong>${urlScope.excluded_count ?? 0}</strong></span>
          <span>js in-scope <strong>${urlScope.js_in_scope ?? 0}</strong></span>
          <span>JS endpoints <strong>${urlScope.route_candidates ?? 0}</strong>${urlScope.route_candidate_rows && urlScope.route_candidate_rows !== urlScope.route_candidates ? ` <span class="muted">(${fmtNum(urlScope.route_candidate_rows)} sightings)</span>` : ""}</span>
        </div>
        <div class="scope-box crawl-box">
          <div class="field">URI crawl (${inScopeAlive} in-scope alive host(s))</div>
          <div class="actions" id="crawl-actions">
            <button type="button" ${canCrawl ? "" : "disabled"} id="crawl-start">Crawl (unlimited)</button>
            <button type="button" class="secondary${unlimitedOn ? " active" : ""}" id="crawl-unlimited" data-on="${unlimitedOn ? "1" : "0"}" title="Lift the nuclei target cap, the nuclei stage timeout and the enumeration's per-source timeout. The crawl itself is always unlimited.">Unlimited nuclei + enum: ${unlimitedOn ? "on" : "off"}</button>
            <button type="button" class="secondary${nucleiOn ? " active" : ""}" id="crawl-nuclei" data-on="${nucleiOn ? "1" : "0"}" title="Run the nuclei vulnerability pass after the crawl. Off skips it — URLs, parameters and secrets from the crawl are unaffected.">Run nuclei: ${nucleiOn ? "on" : "off"}</button>
            <button type="button" class="secondary${ignoreRobotsOn ? " active" : ""}" id="crawl-ignore-robots" data-on="${ignoreRobotsOn ? "1" : "0"}" title="Fetch paths robots.txt disallows. Off by default — only turn this on for a target you are authorised to test. Saved on the scan when you start a crawl.">Ignore robots: ${ignoreRobotsOn ? "on" : "off"}</button>
            <button type="button" class="secondary${externalScriptsOn ? " active" : ""}" id="crawl-external-scripts" data-on="${externalScriptsOn ? "1" : "0"}" title="Fetch the cross-host scripts pages reference and analyse them for routes, params and secrets. Off by default: it sends requests to hosts outside your target's scope. Saved on the scan when you start a crawl.">Third-party JS: ${externalScriptsOn ? "on" : "off"}</button>
            <button type="button" class="secondary${archivedBundlesOn ? " active" : ""}" id="crawl-archived-bundles" data-on="${archivedBundlesOn ? "1" : "0"}" title="Fetch the domain's archived JS/JSON captures from the Wayback Machine and analyse them — slower, but it finds credentials rotated out of the live bundles. Saved on the scan when you start a crawl.">Archived bundles: ${archivedBundlesOn ? "on" : "off"}</button>
            <button type="button" class="secondary${authDiffOn ? " active" : ""}" id="crawl-auth-diff" data-on="${authDiffOn ? "1" : "0"}" title="After route verification, replay every verified route with the scan's auth config and a second identity — the secondary (low-priv) role when the scan has one, an unauthenticated client otherwise. Endpoints answering both identically are flagged potential_bac (admin-rated review, never auto-confirmed). Off by default.">Auth diff: ${authDiffOn ? "on" : "off"}</button>
            <button type="button" class="secondary${verifySecretsOn ? " active" : ""}" id="crawl-verify-secrets" data-on="${verifySecretsOn ? "1" : "0"}" title="After the crawl, run safe read-only live checks against high-signal credentials found in JS (GitHub, Slack, Stripe, Google keys). Off by default — the tool never uses a found key unless you ask. Saved on the scan when you start a crawl.">Verify secrets: ${verifySecretsOn ? "on" : "off"}</button>
            <button type="button" class="secondary${probeWSOn ? " active" : ""}" id="crawl-probe-ws" data-on="${probeWSOn ? "1" : "0"}" title="After the crawl, open the WebSocket handshake at each ws-discovery endpoint and record the verdict (connected / auth_required / refused / tls_error). No frame is ever sent. Off by default — opening a socket is active probing. Saved on the scan when you start a crawl.">Probe WS: ${probeWSOn ? "on" : "off"}</button>
            <button type="button" class="secondary${confirmSignalsOn ? " active" : ""}" id="crawl-confirm-signals" data-on="${confirmSignalsOn ? "1" : "0"}" title="Passive signal findings are always collected from responses already fetched. This adds the active requests: each collected query parameter and a sample of alive in-scope URLs are replayed once with a harmless canary (GET only, jsscan + 8 hex chars) to confirm reflection, open redirect, CORS and cache behaviour. Capped at 40 params / 20 redirect / 1 CORS per host / 15 cache probes. Off by default.">Confirm signals: ${confirmSignalsOn ? "on" : "off"}</button>
            <button type="button" class="secondary" id="clear-crawl-btn"${canClear ? "" : " disabled"}>Clear crawl</button>
            ${crawling ? `<button type="button" class="secondary" id="stop-btn">Stop</button>` : ""}
            ${canResumeCrawl ? `<button type="button" id="resume-btn">Resume</button>` : ""}
            <span class="muted">${crawling ? "Crawling…" : (canCrawl ? "Same-host spider, no caps" : "Need in-scope alive hosts")}</span>
          </div>
        </div>
        <div class="actions">
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=urls">Export in-scope urls</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=urls-all">Export all urls</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=js">Export in-scope js</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=routes">Export JS route candidates</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=routes-verified">Export verified routes</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=params">Export all params</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=params-wordlist">Export param wordlist</a>
          <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=secrets-high" title="Critical and high severity rows only — verbatim values, for triage. For typed signal findings use “Export signal secrets”; for the full forensic dump use the export picker.">Export high-severity secrets</a>
        </div>
        <div class="scope-box">
          <div class="field">Out of scope from hosts page</div>
          <p class="muted" style="margin:0.35rem 0 0.75rem">${hostExcluded.length
            ? `${hostExcluded.length} host(s) excluded on the Hosts tab — their URLs are hidden from the in-scope list here.`
            : "None — set host OOS on the Hosts tab first."}</p>
          ${hostExcluded.length ? `<div style="margin:0 0 0.75rem">${hostExcluded.map(h => `<span class="tag">${esc(h)}</span>`).join(" ")}</div>` : ""}
          <div class="counts" style="margin:0 0 0.75rem">
            <span>urls total <strong>${urlScope.total ?? 0}</strong></span>
            <span>in scope <strong>${urlScope.in_scope ?? 0}</strong></span>
            <span>hidden by scope <strong>${urlScope.excluded_count ?? 0}</strong></span>
          </div>
          <label class="field">Extra URI / host exclusions
            <textarea id="url-exclude-text" rows="5" placeholder="Full URLs or bare hostnames, one per line&#10;https://app.example.com/logout&#10;old.example.com">${esc(arr(urlExcluded).join("\n"))}</textarea>
          </label>
          <div class="actions">
            <button type="button" class="secondary" id="url-exclude-btn">Remove out of scope</button>
            <button type="button" class="secondary" id="clear-url-exclude-btn"${urlExcluded.length ? "" : " disabled"}>Clear URI exclusions</button>
            <span class="muted">${urlExcluded.length ? `${urlExcluded.length} extra URI exclusion(s)` : "Host OOS above is already applied; a bare hostname works here too"}</span>
          </div>
        </div>
        <div class="filters" id="url-filters">
          ${["in_scope", "out_of_scope", "all", "page", "js", "other", "route", "verified", "unverified", "config-probe", "ws-discovery"].map((f) =>
            `<button type="button" data-uf="${f}" class="${state.urlFilter === f ? "active" : ""}">${f === "route" ? "JS route candidates" : (f === "verified" ? "Verified routes" : (f === "unverified" ? "Unverified routes" : (f === "config-probe" ? "Config probes" : (f === "ws-discovery" ? "WS / realtime" : f))))}</button>`
          ).join("")}
        </div>
        ${sourceFilterActive ? `<p class="muted">Source filter — ${state.urlFilter === "config-probe" ? "paths the crawl probed from its built-in config list" : "WebSocket / EventSource endpoints found in scripts"}, filtered on the server before paging.</p>` : ""}
        <div class="filters" id="url-sort">
          <span class="muted" style="align-self: center;">Sort</span>
          ${[["count_desc", "Most URIs"], ["count_asc", "Fewest URIs"]].map(([key, label]) =>
            `<button type="button" data-usort="${key}" class="${state.urlSort === key ? "active" : ""}">${label}</button>`
          ).join("")}
        </div>
        ${state.urlFilter === "route" || (crawlCounts.route ?? 0) > 0 ? `<p class="muted">JS route candidates are unverified strings extracted from in-scope scripts. Relative paths stay unresolved; the source column identifies the script. Review scope and API base before testing.</p>` : ""}
        <form class="uri-search" id="url-search-form">
          <input type="search" name="q" value="${esc(state.urlSearch)}" placeholder="Search URI, host, or title" />
          <button type="submit" class="secondary">Search</button>
        </form>
        <div class="uri-groups">
          ${urlsByHost.size ? [...urlsByHost].map(([host, hostURLs], idx) => `
            <details class="uri-host"${idx === 0 ? " open" : ""}><summary><strong>${esc(host)}</strong><span class="muted">${hostURLs.length} URI${hostURLs.length === 1 ? "" : "s"}</span></summary>
              <div style="overflow:auto"><table><thead><tr><th>URI</th><th>kind</th><th class="hide-sm">status / method</th><th class="hide-sm">source</th><th class="hide-sm">verified</th><th class="hide-sm">parent</th><th class="hide-sm">body hash</th><th class="hide-sm">type / title</th><th></th></tr></thead><tbody>
                ${hostURLs.map((u) => `<tr class="${u.out_of_scope ? "oos" : ""}"><td>${u.unverified ? `<code>${esc(u.url)}</code>` : `<a class="url" href="${esc(u.url)}" target="_blank" rel="noopener">${esc(u.url)}</a>`}</td><td>${u.unverified ? "route candidate · unverified" : esc(u.kind)}</td><td class="hide-sm">${u.method || u.status_code ? esc(u.method || String(u.status_code)) : ""}</td><td class="hide-sm">${esc(u.source || "")}${u.source === "wayback-archive" ? ` <span class="badge" title="This URL came from a Wayback Machine snapshot, not the live site">archived</span>` : ""}${u.ws_status ? ` <span class="badge ${u.ws_status === "connected" ? "ok" : (u.ws_status === "auth_required" ? "warn" : "danger")}" title="WebSocket handshake verdict">${esc(u.ws_status)}</span>` : ""}</td><td class="hide-sm">${u.unverified ? "<span class='badge warn'>unverified</span>" : "<span class='badge ok'>verified</span>"}</td><td class="hide-sm">${esc(u.parent_url || "")}</td><td class="hide-sm"><code>${esc(u.body_hash ? u.body_hash.substring(0, 16) + "…" : "")}</code></td><td class="hide-sm">${esc(u.candidate_type || u.title || "")}</td><td class="curl-col"><button type="button" class="secondary replay-url" data-scan="${esc(scan.id)}" data-url="${esc(u.url)}" title="Send just this URI through the proxy saved in the replay dialog (Shift-click to open the dialog aimed at this URI only)">Replay ↗</button></td></tr>`).join("")}
              </tbody></table></div>
            </details>`).join("") : `<p class="muted">${urls.length ? "No URLs in this filter" : "No crawl results yet — start the crawl above"}</p>`}
        </div>
        <div class="uri-pagination" id="url-pagination">
          <span class="muted">${grouped
            ? `Showing subdomains ${hostOffset + 1}–${hostOffset + pageHosts} of ${hostTotal} · ${urls.length} URL(s) on this page · sorted by ${({ count_desc: "most URIs", count_asc: "fewest URIs" }[state.urlSort] || "most URIs")}`
            : (resultCount ? `Showing ${pageData.offset + 1}–${Math.min(pageData.offset + urls.length, resultCount)} of ${resultCount}` : "No matching URIs")}</span>
          <div class="actions">
            <span class="muted">Subdomains per page</span>
            <div class="filters" style="margin:0">
              ${[10, 20, 50, 100, 200, 500, 1000].map((n) =>
                `<button type="button" data-psize="${n}" class="${state.urlPageSize === n ? "active" : ""}">${n}</button>`
              ).join("")}
            </div>
            <button type="button" class="secondary" data-page="prev" ${state.urlPage <= 0 ? "disabled" : ""}>Previous</button>
            <button type="button" class="secondary" data-page="next" ${grouped ? (lastHostPage ? "disabled" : "") : (pageData.offset + urls.length >= resultCount ? "disabled" : "")}>Next</button>
          </div>
        </div>
      </section>`;

    document.getElementById("url-filters")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-uf]");
      if (!btn) return;
      state.urlFilter = btn.getAttribute("data-uf");
      refreshURIs(scan, 0);
    });
    document.getElementById("url-sort")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-usort]");
      if (!btn) return;
      state.urlSort = btn.getAttribute("data-usort");
      // Reordering invalidates the current offset, so go back to the first page.
      refreshURIs(scan, 0);
    });
    // Debounced live search: repaint keeps focus + caret so typing never jumps.
    clearTimeout(state.searchTimer);
    const searchInputEl = document.querySelector("#url-search-form input[name=q]");
    searchInputEl?.addEventListener("input", () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => {
        state.urlSearch = searchInputEl.value.trim();
        state.refocusSearch = true;
        refreshURIs(scan, 0);
      }, 300);
    });
    document.getElementById("url-search-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      clearTimeout(state.searchTimer);
      state.urlSearch = String(new FormData(e.currentTarget).get("q") || "").trim();
      refreshURIs(scan, 0);
    });
    document.getElementById("url-pagination")?.addEventListener("click", (e) => {
      const size = e.target.closest("button[data-psize]");
      if (size) {
        state.urlPageSize = parseInt(size.getAttribute("data-psize"), 10) || 100;
        refreshURIs(scan, 0);
        return;
      }
      const btn = e.target.closest("button[data-page]");
      if (!btn || btn.disabled) return;
      refreshURIs(scan, state.urlPage + (btn.dataset.page === "next" ? 1 : -1));
    });
    wireStopResume(scan, (next) => refreshURIs(next), "urls");
    document.getElementById("clear-crawl-btn")?.addEventListener("click", async () => {
      if (!(await uiConfirm("Clear crawl data?", "All crawled URLs, route candidates and URI exclusions for this scan are removed."))) return;
      try {
        const next = await api(`/api/scans/${scan.id}/crawl`, { method: "DELETE" });
        state.urlFilter = "in_scope";
        await refreshURIs(next, 0);
        showToast("Crawl data cleared", "info");
      } catch (err) { showToast(err.message, "error"); }
    });
    document.getElementById("url-exclude-btn")?.addEventListener("click", async () => {
      const text = document.getElementById("url-exclude-text")?.value || "";
      const btn = document.getElementById("url-exclude-btn");
      btn.disabled = true;
      btn.textContent = "Applying…";
      try {
        const next = await api(`/api/scans/${scan.id}/exclude-urls`, {
          method: "POST",
          body: JSON.stringify({ text }),
        });
        state.urlFilter = "in_scope";
        await refreshURIs(next, 0);
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Remove out of scope";
        showToast(err.message, "error");
      }
    });
    document.getElementById("clear-url-exclude-btn")?.addEventListener("click", async () => {
      try {
        const next = await api(`/api/scans/${scan.id}/exclude-urls`, { method: "DELETE" });
        state.urlFilter = "in_scope";
        await refreshURIs(next, 0);
        showToast("URI exclusions cleared", "info");
      } catch (err) { showToast(err.message, "error"); }
    });
    if (state.refocusSearch) {
      state.refocusSearch = false;
      const si = document.querySelector("#url-search-form input[name=q]");
      if (si) { si.focus(); si.setSelectionRange(si.value.length, si.value.length); }
    }
    const wireCrawlToggle = (id, label) => {
      document.getElementById(id)?.addEventListener("click", (e) => {
        const el = e.currentTarget;
        const on = el.getAttribute("data-on") !== "1";
        el.setAttribute("data-on", on ? "1" : "0");
        el.textContent = `${label}: ${on ? "on" : "off"}`;
        el.classList.toggle("active", on);
      });
    };
    wireCrawlToggle("crawl-unlimited", "Unlimited");
    wireCrawlToggle("crawl-nuclei", "Run nuclei");
    wireCrawlToggle("crawl-ignore-robots", "Ignore robots");
    wireCrawlToggle("crawl-external-scripts", "Third-party JS");
    wireCrawlToggle("crawl-archived-bundles", "Archived bundles");
    wireCrawlToggle("crawl-auth-diff", "Auth diff");
    wireCrawlToggle("crawl-verify-secrets", "Verify secrets");
    wireCrawlToggle("crawl-probe-ws", "Probe WS");
    wireCrawlToggle("crawl-confirm-signals", "Confirm signals");
    document.getElementById("crawl-start")?.addEventListener("click", async () => {
      try {
        await api(`/api/scans/${scan.id}/crawl`, {
          method: "POST",
          body: JSON.stringify({
            unlimited: document.getElementById("crawl-unlimited")?.getAttribute("data-on") === "1",
            ignore_robots: document.getElementById("crawl-ignore-robots")?.getAttribute("data-on") === "1",
            fetch_external_scripts: document.getElementById("crawl-external-scripts")?.getAttribute("data-on") === "1",
            archived_bundles: document.getElementById("crawl-archived-bundles")?.getAttribute("data-on") === "1",
            auth_diff: document.getElementById("crawl-auth-diff")?.getAttribute("data-on") === "1",
            verify_secrets: document.getElementById("crawl-verify-secrets")?.getAttribute("data-on") === "1",
            probe_websockets: document.getElementById("crawl-probe-ws")?.getAttribute("data-on") === "1",
            confirm_signals: document.getElementById("crawl-confirm-signals")?.getAttribute("data-on") === "1",
            nuclei: document.getElementById("crawl-nuclei")?.getAttribute("data-on") === "1",
          }),
        });
        state.urlFilter = "in_scope";
        watchEvents(scan.id, "urls", async () => {
          const next = await api(`/api/scans/${scan.id}`);
          await refreshURIs(next, 0);
        });
        const next = await api(`/api/scans/${scan.id}`);
        await refreshURIs(next, 0);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  }

  function wireStopResume(scan, paint, sseView) {
    document.getElementById("stop-btn")?.addEventListener("click", async () => {
      const btn = document.getElementById("stop-btn");
      const msg = document.getElementById("progress-msg");
      try {
        if (btn) {
          btn.disabled = true;
          btn.textContent = "Stopping…";
        }
        if (msg) msg.textContent = "Stop requested; waiting for the current crawl step to return.";
        await api(`/api/scans/${scan.id}/stop`, { method: "POST", body: "{}" });
        let next = await api(`/api/scans/${scan.id}`);
        for (let attempt = 0; attempt < 5 && next.status === "crawling"; attempt++) {
          await new Promise((resolve) => setTimeout(resolve, 700));
          next = await api(`/api/scans/${scan.id}`);
        }
        paint(next);
        if (next.status === "crawling") {
          showToast("Stop requested; the worker is still finishing the current crawl step.");
        }
      } catch (err) {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Stop";
        }
        showToast(err.message, "error");
      }
    });
    document.getElementById("resume-btn")?.addEventListener("click", async () => {
      try {
        await api(`/api/scans/${scan.id}/resume`, { method: "POST", body: "{}" });
        watchEvents(scan.id, sseView, async () => {
          const next = await api(`/api/scans/${scan.id}`);
          paint(next);
        });
        const next = await api(`/api/scans/${scan.id}`);
        paint(next);
      } catch (err) { showToast(err.message, "error"); }
    });
    document.getElementById("rescan-btn")?.addEventListener("click", async () => {
      const btn = document.getElementById("rescan-btn");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Rescanning…";
      }
      try {
        await api(`/api/scans/${scan.id}/rescan`, { method: "POST", body: "{}" });
        watchEvents(scan.id, "hosts", async () => {
          const next = await api(`/api/scans/${scan.id}`);
          paint(next);
        });
        const next = await api(`/api/scans/${scan.id}`);
        paint(next);
      } catch (err) {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Scan again";
        }
        showToast(err.message, "error");
      }
    });
    document.getElementById("delete-btn")?.addEventListener("click", async () => {
      if (!(await uiConfirm("Delete this scan?", "Every host, URL, secret and finding stored for this run is removed permanently."))) return;
      try {
        await api(`/api/scans/${scan.id}`, { method: "DELETE" });
        showToast("Scan deleted", "info");
        location.hash = "#/history";
      } catch (err) { showToast(err.message, "error"); }
    });
  }

  function watchEvents(id, view, onUpdate) {
    closeES();
    const es = new EventSource(`/api/scans/${id}/events`);
    state.es = es;
    // A progress event is not a reason to re-read the scan: the crawl emits one
    // every few scripts, and each refresh is the full scan payload plus (on the
    // URI page) a paged URL query. Re-reading on every frame held the store's
    // single connection against the crawl's own writer — the dashboard went
    // unresponsive while a scan ran. Coalesce to one refresh per window, never
    // overlapping, and always refresh once when a terminal frame arrives.
    let inFlight = false;
    let queued = false;
    let lastRefresh = 0;
    const REFRESH_MIN_MS = 4000;
    let refreshTimer = null;
    const runRefresh = async () => {
      if (!sseViewMatches(id, view)) return;
      if (inFlight) { queued = true; return; }
      inFlight = true;
      try { await onUpdate(); } finally {
        inFlight = false;
        lastRefresh = Date.now();
        if (queued) { queued = false; scheduleRefresh(); }
      }
    };
    const scheduleRefresh = () => {
      const wait = REFRESH_MIN_MS - (Date.now() - lastRefresh);
      if (wait <= 0) { runRefresh(); return; }
      if (refreshTimer) return;
      refreshTimer = setTimeout(() => { refreshTimer = null; runRefresh(); }, wait);
    };
    const cancelRefresh = () => {
      if (refreshTimer) { clearTimeout(refreshTimer); refreshTimer = null; }
    };
    es.onmessage = async (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        if (sseViewMatches(id, view)) {
          const bar = document.getElementById("bar");
          const pm = document.getElementById("progress-msg");
          if (bar && typeof ev.pct === "number") {
            bar.style.width = `${ev.pct}%`;
            bar.parentElement.className = `progress ${progressMode(ev.stage)}`;
          }
          if (pm) pm.textContent = ev.message || "";
        }
        if (ev.stage === "nuclei" && /not found/i.test(String(ev.message || ""))) {
          // A skipped nuclei pass is a warning, not progress: record it so the banner
          // is re-rendered on every repaint instead of vanishing with the toast.
          if (sseViewMatches(id, view)) addScanWarning(ev.message);
        }
        if (ev.done) {
          cancelRefresh();
          closeES();
          // A terminal frame is the one refresh that must not wait.
          if (sseViewMatches(id, view)) await onUpdate();
        } else if (ev.stage === "crawling" && String(ev.message || "").startsWith("JS route candidates:")) {
          // Route candidates change the URL listing, never the host list — the
          // scan page's host table is fixed once the live stage has run, so it
          // has nothing to re-read here.
          if (view !== "hosts") scheduleRefresh();
        } else if ((ev.stage === "nuclei" || ev.stage === "authdiff" || ev.stage === "verifying_secrets") &&
          (ev.pct >= 95 || /(complete|completed|done|finished)/i.test(String(ev.message || "")))) {
          // Post-crawl stages flip the dashboard from "crawling" to findings; refresh
          // at their milestones instead of waiting for the terminal event.
          scheduleRefresh();
        } else if ((ev.stage === "probing" || ev.stage === "crawling") && ev.pct >= 95) {
          scheduleRefresh();
        }
      } catch (_) { /* ignore */ }
    };
  }

  function closeES() {
    if (state.es) {
      state.es.close();
      state.es = null;
    }
  }

  function progressWidth(status) {
    switch (status) {
      case "queued": return 2;
      case "enumerating": return 35;
      case "probing": return 70;
      case "crawling": return 85;
      case "stopped":
      case "cancelled":
      case "done":
      case "error": return 100;
      default: return 5;
    }
  }

  function progressMode(status) {
    return ["queued", "enumerating", "probing", "crawling"].includes(status) ? `active ${status}` : "";
  }

  function isTerminal(status) {
    return status === "done" || status === "error" || status === "cancelled" || status === "stopped";
  }

  function countStatus(hosts, status) {
    return hosts.filter((h) => h.status === status).length;
  }

  async function api(path, opts = {}) {
    const { headers, ...rest } = opts;
    const res = await fetch(path, {
      ...rest,
      headers: { "Content-Type": "application/json", ...(headers || {}) },
    });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      const msg = (data && data.error) || res.statusText || "request failed";
      throw new Error(msg);
    }
    return data;
  }

  const MULTI_LABEL_SUFFIXES = ["co.uk", "gov.uk", "ac.uk", "org.uk", "me.uk", "co.in", "co.jp", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "com.mx", "com.ar", "com.tr", "co.kr", "or.kr", "co.id", "com.sg", "com.hk", "co.th", "com.ph", "com.my"];

  function looksLikeSubdomain(value) {
    const labels = String(value || "").trim().toLowerCase().split(".");
    if (labels.length <= 2) return false;
    const suffix = labels[labels.length - 2] + "." + labels[labels.length - 1];
    if (MULTI_LABEL_SUFFIXES.includes(suffix)) return labels.length > 3;
    return true;
  }

  // A payload field can be null rather than absent: Go's nil slice marshals as JSON null,
  // and rows written by an older build still carry it. A view must survive that — the scan
  // page once died on `Cannot read properties of null (reading 'join')` because one reader
  // trusted a certificate's key usage to be an array.
  function arr(v) {
    return Array.isArray(v) ? v : [];
  }

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtTime(s) {
    try {
      const when = new Date(s);
      if (Number.isNaN(when.getTime())) return String(s);
      return when.toLocaleString(undefined, {
        year: "numeric", month: "short", day: "2-digit",
        hour: "2-digit", minute: "2-digit", hour12: true,
        timeZoneName: "short",
      }).replace(/\b(am|pm)\b/i, (part) => part.toUpperCase());
    } catch {
      return String(s);
    }
  }

  // Short clock stamp for log rows (same-day events read best as h:MM:SS AM/PM).
  function fmtClock(s) {
    try {
      return new Date(s).toLocaleTimeString([], {
        hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: true,
      }).replace(/\b(am|pm)\b/i, (part) => part.toUpperCase());
    } catch { return String(s); }
  }

  // Animated counters: ease each stat from 0 to its target so the strip feels alive
  // on load. Skipped entirely under prefers-reduced-motion.
  function countUpStats(root) {
    root.querySelectorAll("[data-count]").forEach((el) => {
      const target = parseInt(el.getAttribute("data-count") || "0", 10) || 0;
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
        el.textContent = fmtNum(target);
        return;
      }
      const t0 = performance.now();
      const dur = 750;
      const tick = (t) => {
        const p = Math.min(1, (t - t0) / dur);
        const eased = 1 - Math.pow(1 - p, 3);
        el.textContent = fmtNum(Math.round(target * eased));
        if (p < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    });
  }

  // ---- Proxy replay modal -------------------------------------------------
  // Replaces the earlier prompt()/confirm() pair: native dialogs are unstyled,
  // unreadable in dark mode and impossible to cancel cleanly.
  let replayModalEl = null;

  const REPLAY_PROXY_KEY = "replayProxyUrl";
  const REPLAY_PROXY_DEFAULT = "http://127.0.0.1:8081";

  function closeReplayModal() {
    if (replayModalEl) {
      replayModalEl.remove();
      replayModalEl = null;
    }
  }

  // openReplayModal renders the replay dialog. With no `target` it replays the whole scan
  // (the scan page's button); with a target it replays one row — that is what a Shift-click
  // on a row's Replay button opens, so a single endpoint can be aimed at a proxy without
  // firing blindly.
  function openReplayModal(scan, target = null) {
    closeReplayModal();
    const savedProxy = localStorage.getItem(REPLAY_PROXY_KEY) || REPLAY_PROXY_DEFAULT;
    const wrap = document.createElement("div");
    wrap.className = "modal-backdrop";
    wrap.innerHTML = `
      <div class="modal" role="dialog" aria-modal="true" aria-labelledby="replay-title">
        <h3 id="replay-title">${target ? "Replay one request" : "Proxy replay"}</h3>
        <p class="muted">${target
          ? "Sends just the request below through a proxy you control. Only loopback addresses (127.0.0.1 / ::1) are accepted."
          : "Sends this scan's verified routes and request skeletons through a proxy you control. Only loopback addresses (127.0.0.1 / ::1) are accepted — the scanner does not hand collected requests to a remote collector."}</p>
        ${target && target.label ? `<p><code>${esc(target.label)}</code></p>` : ""}
        <label class="field">Proxy URL
          <input type="text" id="replay-proxy" value="${esc(savedProxy)}" spellcheck="false" autocomplete="off" />
        </label>
        <div class="actions" style="margin-top:1rem">
          <button type="button" class="secondary" id="replay-save" title="Remember this proxy URL for the row-level Replay buttons, without replaying anything now">Save Proxy URL</button>
          <button type="button" class="secondary" id="replay-cancel">Cancel</button>
          <button type="button" id="replay-run">${target ? "Replay this request" : "Replay"}</button>
        </div>
      </div>`;
    document.body.appendChild(wrap);
    replayModalEl = wrap;

    wrap.addEventListener("click", (e) => { if (e.target === wrap) closeReplayModal(); });
    wrap.querySelector("#replay-cancel")?.addEventListener("click", closeReplayModal);
    wrap.querySelector("#replay-save")?.addEventListener("click", () => {
      const proxy = String(wrap.querySelector("#replay-proxy")?.value || "").trim();
      if (!proxy) {
        showToast("Proxy URL is required", "error");
        return;
      }
      localStorage.setItem(REPLAY_PROXY_KEY, proxy);
      closeReplayModal();
      showToast("Proxy URL saved", "ok");
    });
    wrap.querySelector("#replay-run")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const proxy = String(wrap.querySelector("#replay-proxy")?.value || "").trim();
      if (!proxy) {
        showToast("Proxy URL is required", "error");
        return;
      }
      localStorage.setItem(REPLAY_PROXY_KEY, proxy);
      btn.disabled = true;
      btn.textContent = "Replaying…";
      try {
        // only_verified is gone: the replay pass always sends the scan's verified routes
        // plus its request skeletons, and row-level targets are exactly the clicked row.
        const res = await api(`/api/scans/${scan.id}/replay`, {
          method: "POST",
          body: JSON.stringify(target ? { proxy_url: proxy, ...target.payload } : { proxy_url: proxy }),
        });
        const errCount = (res.errors || []).length;
        // A replay that sent nothing must say why: the rows that carry no
        // request context have no endpoint to send, and an operator who sees
        // "0 sent" deserves to know that is the reason and not a failure.
        const skipped = res.skipped_reason
          ? `, ${res.skipped_reason}`
          : (res.skipped ? `, ${res.skipped} row(s) not replayable` : "");
        const capped = res.capped ? " (capped)" : "";
        showToast(`Replay through local proxy: ${res.sent ?? 0} sent${skipped}${errCount ? `, ${errCount} error(s)` : ""}${capped}`,
          errCount ? "error" : "ok");
        closeReplayModal();
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
        btn.textContent = target ? "Replay this request" : "Replay";
      }
    });
    wrap.querySelector("#replay-proxy")?.focus();
  }

  // ---- Schedule badge & controls -----------------------------------------
  // A monitor is a scan with an interval. The badge is deliberately tiny: it sits in a
  // heading, not in a panel of its own, and it also renders from the compact history rows
  // (which carry the two schedule fields rather than the whole options object).
  function scheduleInfo(scan) {
    const opts = scan?.options || {};
    const mins = Number(opts.schedule_interval_min ?? scan?.schedule_interval_min ?? 0);
    const paused = Boolean(opts.schedule_paused ?? scan?.schedule_paused ?? false);
    const webhook = String(opts.webhook_url ?? "");
    return { mins, paused, webhook };
  }

  function scheduleBadge(scan) {
    const { mins, paused } = scheduleInfo(scan);
    if (!(mins > 0)) return "";
    if (paused) {
      return `<span class="badge schedule paused" title="Monitoring paused — the interval and history are kept, nothing fires until you resume">⏸ Paused</span>`;
    }
    return `<span class="badge schedule" title="A fresh scan runs every ${mins} minute(s); a webhook alert fires when a run adds hosts, secrets, nuclei findings or changed JS">⏱ Every ${mins}m</span>`;
  }

  // scheduleControl renders the monitor editor on the scan page: set/update the interval,
  // pause or resume, and clear it. All three post to PATCH /api/scans/{id}/schedule.
  function scheduleControl(scan) {
    const { mins, paused, webhook } = scheduleInfo(scan);
    return `<div class="actions schedule-control" id="schedule-actions" data-scan="${esc(scan.id)}">
      <span class="muted">Monitor</span>
      <input type="number" id="schedule-interval" min="1" placeholder="minutes" value="${mins > 0 ? mins : ""}" aria-label="Schedule interval in minutes" />
      <button type="button" class="secondary" id="schedule-apply">${mins > 0 ? "Update" : "Schedule"}</button>
      ${mins > 0 ? `<button type="button" class="secondary" id="schedule-pause">${paused ? "Resume" : "Pause"}</button>
      <button type="button" class="secondary" id="schedule-clear">Clear</button>` : ""}
      <input type="text" id="schedule-webhook" placeholder="webhook URL (optional)" value="${esc(webhook)}" aria-label="Webhook URL for diff alerts" />
    </div>`;
  }

  // ---- cURL skeletons -----------------------------------------------------
  // Mirrors the server-side body-shape rendering: keys real, values empty.
  function parseShapeInto(shape, out) {
    const body = String(shape || "").slice(1, -1);
    let i = 0;
    while (i < body.length) {
      const start = i;
      while (i < body.length && !":,{".includes(body[i])) i++;
      const key = body.slice(start, i).trim();
      if (!key) { i++; continue; }
      if (body[i] === ":") i++;
      if (body[i] === "{") {
        let depth = 0;
        const subStart = i;
        while (i < body.length) {
          if (body[i] === "{") depth++;
          else if (body[i] === "}") depth--;
          i++;
          if (depth === 0) break;
        }
        const sub = {};
        parseShapeInto(body.slice(subStart, i), sub);
        out[key] = sub;
      } else {
        out[key] = "";
        while (i < body.length && body[i] !== ",") i++;
      }
      while (i < body.length && body[i] === ",") i++;
    }
    return out;
  }

  function shapeStub(shape) {
    const s = String(shape || "").trim();
    if (!s.startsWith("{")) return "{}";
    try { return JSON.stringify(parseShapeInto(s, {})); } catch { return "{}"; }
  }

  // methodFor picks a verb a copied request can actually carry. An unknown method ("?" or
  // empty) is the common case for skeletons extracted without an enclosing call site, and
  // "curl -X ?" or "? /path HTTP/1.1" is worse than a guess: a shape with a body implies
  // POST, anything else is a safe GET.
  function methodFor(p) {
    const raw = String(p.http_method || "").trim().toUpperCase();
    if (raw && raw !== "?") return raw;
    const hasBody = String(p.body_shape || "").trim() !== "";
    return hasBody ? "POST" : "GET";
  }

  function curlFor(p) {
    const method = methodFor(p);
    let target = String(p.endpoint || "").trim();
    if (target && !/^https?:\/\//i.test(target)) {
      target = `https://${p.host || "TARGET"}${target.startsWith("/") ? "" : "/"}${target}`;
    }
    if (!target) target = p.source_url || `https://${p.host || "TARGET"}/`;
    const parts = [
      `curl -X ${method} '${target}'`,
      "-H 'User-Agent: jsscan/1.0 (authorized security assessment)'",
    ];
    if (p.param_type === "graphql") {
      parts.push("-H 'Content-Type: application/json'", `--data '{"query":"","variables":{}}'`);
    } else if (p.param_type === "body_json") {
      parts.push("-H 'Content-Type: application/json'", `--data '${shapeStub(p.body_shape)}'`);
    }
    return parts.join(" ");
  }

  // rawHTTP renders the same request as a protocol-level block, for pasting into a proxy
  // or a repeater rather than a shell.
  function rawHTTP(p) {
    const method = methodFor(p);
    let target = String(p.endpoint || "").trim();
    if (!target) target = p.source_url || "/";
    let origin = "TARGET";
    let path = target;
    try {
      const u = new URL(/^https?:\/\//i.test(target) ? target : `https://${p.host || "TARGET"}${target.startsWith("/") ? "" : "/"}${target}`);
      origin = u.host;
      path = `${u.pathname}${u.search}`;
    } catch { /* keep the raw target */ }
    const lines = [`${method} ${path} HTTP/1.1`, `Host: ${origin}`,
      "User-Agent: jsscan/1.0 (authorized security assessment)"];
    const bodyJSON = p.param_type === "body_json" ? shapeStub(p.body_shape) : "";
    if (p.param_type === "graphql") {
      lines.push("Content-Type: application/json");
      const gql = `{"query":"","variables":{}}`;
      lines.push(`Content-Length: ${gql.length}`, "", gql);
      return lines.join("\n");
    }
    if (bodyJSON && method !== "GET") {
      lines.push("Content-Type: application/json");
      lines.push(`Content-Length: ${bodyJSON.length}`, "", bodyJSON);
    }
    return lines.join("\n");
  }

  // replayThroughProxy posts one targeted replay — a single skeleton or URL — through the
  // proxy saved in the replay modal, so a row can be sent to Burp/httpx without opening
  // the modal again. The server still enforces loopback-only.
  async function replayThroughProxy(scanID, payload, btn) {
    const proxy = localStorage.getItem(REPLAY_PROXY_KEY) || REPLAY_PROXY_DEFAULT;
    const label = btn ? btn.textContent : "";
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Sending…";
    }
    try {
      // only_verified is gone: the replay pass always sends the scan's verified routes
      // plus its request skeletons, and row-level targets are exactly the clicked row.
      const res = await api(`/api/scans/${scanID}/replay`, {
        method: "POST",
        body: JSON.stringify({ proxy_url: proxy, ...payload }),
      });
      const errCount = (res.errors || []).length;
      // A replay that sent nothing must say why: the rows that carry no
      // request context have no endpoint to send, and an operator who sees
      // "Sent 0" deserves to know that is the reason and not a failure.
      const skipped = res.skipped_reason
        ? `, ${res.skipped_reason}`
        : (res.skipped ? `, ${res.skipped} row(s) not replayable` : "");
      const capped = res.capped ? " (capped)" : "";
      showToast(`Sent ${res.sent ?? 0} to ${proxy}${skipped}${errCount ? `, ${errCount} error(s)` : ""}${capped}`,
        errCount ? "error" : "ok");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = label;
      }
    }
  }

  // rowActions builds the per-row request actions for anything that can be described as a
  // method + absolute endpoint (parameter rows and auth-diff rows alike). `p.skeleton` is
  // optional: when it is absent the replay payload falls back to the endpoint URL.
  function rowActions(scanID, p) {
    return `<button type="button" class="secondary copy-curl" data-curl="${esc(curlFor(p))}" title="Copy a ready-to-run curl command">Copy cURL</button>
      <button type="button" class="secondary copy-raw" data-raw="${esc(rawHTTP(p))}" title="Copy the raw HTTP request">Copy Raw HTTP</button>
      <button type="button" class="secondary replay-one" data-scan="${esc(scanID)}" data-skeleton="${esc(p.skeleton || "")}" data-endpoint="${esc(p.endpoint || "")}" title="Send just this request through the proxy saved in the replay dialog (Shift-click to open the dialog aimed at this row only)">Replay ↗</button>`;
  }

  function paramRowActions(scan, p) {
    return rowActions(scan.id, p);
  }

  // ---- Scan diff ---------------------------------------------------------
  // A diff of two large runs can carry thousands of rows per table; rendering them all at
  // once freezes the tab. Each section renders the first DIFF_ROW_CAP rows and keeps the
  // remainder in memory behind a "Show all" button, so the cap costs nothing until asked.
  const DIFF_ROW_CAP = 250;
  const diffRegistry = new Map();
  let diffRegistrySeq = 0;

  function diffTable(rows, cols) {
    return `<div style="overflow:auto"><table><thead><tr>${cols.map((c) => `<th>${c.h}</th>`).join("")}</tr></thead>
      <tbody>${rows.map((r) => `<tr>${cols.map((c) => `<td${c.cls ? ` class="${c.cls}"` : ""}>${c.v(r)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  }

  function diffSection(title, rows, cols) {
    if (!rows || !rows.length) return "";
    const shown = rows.slice(0, DIFF_ROW_CAP);
    const rest = rows.length - shown.length;
    const key = `diff${++diffRegistrySeq}`;
    if (rest > 0) diffRegistry.set(key, { rows, cols });
    return `<details class="param-section" open>
      <summary><strong>${title}</strong> <span class="muted">(${rows.length})</span></summary>
      <div style="margin-top:0.5rem">
        <div class="diff-rows" id="${key}">${diffTable(shown, cols)}</div>
        ${rest > 0 ? `<div class="actions diff-more">
          <button type="button" class="secondary diff-show-all" data-diff-key="${key}">Show all (${rest} remaining)</button>
          <span class="muted">First ${DIFF_ROW_CAP} of ${rows.length} rows rendered to keep the page responsive</span>
        </div>` : ""}
      </div>
    </details>`;
  }

  async function renderDiff(id, otherId) {
    state.diffOtherId = otherId || null;
    diffRegistry.clear();
    diffRegistrySeq = 0;
    closeES();
    if (!otherId) {
      app.innerHTML = `<section class="panel"><h2>Scan diff</h2>
        <p class="err">No comparison run selected.</p>
        <p class="muted">Pick a run from the “Compare…” dropdown on the scan page, or select exactly two scans in History and press “Compare (2)”.</p>
        <a class="btn secondary" href="#/scan/${esc(id)}">← Back to scan</a></section>`;
      return;
    }
    app.innerHTML = `<section class="panel"><h2>Scan diff</h2><div class="muted">Loading…</div></section>`;
    try {
      const [diff, scan, findingsRes] = await Promise.all([
        api(`/api/scans/${id}/diff?other=${encodeURIComponent(otherId)}`),
        api(`/api/scans/${id}`),
        api(`/api/scans/${id}/findings`).catch(() => ({ findings: [] })),
      ]);
      const list = (k) => diff[k] || [];
      const added = (k) => list(k).length;
      const badge = (label, n, cls) => `<span class="badge ${cls}">${label} <strong>${n}</strong></span>`;
      const jsChanges = list("js_content_changed");
      // Delta findings are stored like any other finding, under kind "delta"; they are
      // the signals answer to "what changed since the last completed run".
      const deltaFindings = (findingsRes.findings || []).filter((f) => f.kind === "delta");

      app.innerHTML = `<section class="panel">
        <h2>Scan diff</h2>
        <div class="muted">comparing <strong>${esc(scan.domain)}</strong> run ${esc(id)} against ${esc(otherId)}</div>
        <div class="counts" style="margin:0.75rem 0">
          ${badge("+Hosts", added("hosts_added"), added("hosts_added") ? "ok" : "")}
          ${badge("−Hosts", added("hosts_removed"), added("hosts_removed") ? "warn" : "")}
          ${badge("+URLs", added("urls_added"), added("urls_added") ? "ok" : "")}
          ${badge("−URLs", added("urls_removed"), added("urls_removed") ? "warn" : "")}
          ${badge("+Secrets", added("secrets_added"), added("secrets_added") ? "sev-critical" : "")}
          ${badge("+Nuclei", added("nuclei_added"), added("nuclei_added") ? "sev-high" : "")}
          ${badge("JS changed", jsChanges.length, jsChanges.length ? "warn" : "")}
          ${badge("+Params", added("params_added"), "")}
          ${badge("Tech hints", list("tech_hints_changed").length, "")}
          ${badge("Δ findings", deltaFindings.length, deltaFindings.length ? "warn" : "")}
        </div>
        <div class="actions" style="margin-bottom:0.75rem">
          <a class="btn secondary" href="#/scan/${esc(id)}">← Back to scan</a>
          <a class="btn secondary" href="#/history">History</a>
        </div>
        ${diffSection("Hosts added", list("hosts_added"), [
          { h: "Host", v: (r) => esc(r.host) },
          { h: "Status", v: (r) => esc(r.status || "") },
          { h: "CNAME", v: (r) => esc(r.cname || "") },
        ])}
        ${diffSection("Delta findings (new since the previous completed scan)", deltaFindings, [
          { h: "Score", v: (r) => String(r.score) },
          { h: "Kind", v: (r) => esc(r.kind) },
          { h: "Host", v: (r) => esc(r.host || "") },
          { h: "URL", v: (r) => r.url ? `<a class="url" href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a>` : "" },
          { h: "Evidence", v: (r) => esc(r.evidence || "") },
          { h: "Detail", v: (r) => esc(r.detail || "") },
        ])}
        ${diffSection("Hosts removed", list("hosts_removed"), [
          { h: "Host", v: (r) => esc(r.host) },
          { h: "Status", v: (r) => esc(r.status || "") },
          { h: "CNAME", v: (r) => esc(r.cname || "") },
        ])}
        ${diffSection("URLs added", list("urls_added"), [
          { h: "URI", v: (r) => `<a class="url" href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a>` },
          { h: "kind", v: (r) => esc(r.kind || "") },
          { h: "status / method", v: (r) => esc(r.method || String(r.status_code || "")) },
          { h: "source", v: (r) => esc(r.source || "") },
        ])}
        ${diffSection("URLs removed", list("urls_removed"), [
          { h: "URI", v: (r) => esc(r.url) },
          { h: "kind", v: (r) => esc(r.kind || "") },
          { h: "source", v: (r) => esc(r.source || "") },
        ])}
        ${diffSection("Secrets added", list("secrets_added"), [
          { h: "Type", v: (r) => esc(r.type) },
          { h: "Severity", v: (r) => `<span class="sev-${esc(r.severity)}">${esc(r.severity || "")}</span>` },
          { h: "Value", v: (r) => `<code>${esc(r.value)}</code>`, cls: "secret-value" },
          { h: "Source", v: (r) => `<a class="url" href="${esc(r.source_url)}" target="_blank" rel="noopener">${esc(r.source_url)}</a>` },
        ])}
        ${diffSection("Nuclei added", list("nuclei_added"), [
          { h: "Template", v: (r) => esc(r.template_id || r.template || "") },
          { h: "Severity", v: (r) => esc(r.severity || "") },
          { h: "Matched at", v: (r) => esc(r.matched_at || r.host || "") },
        ])}
        ${diffSection("JS content changed", jsChanges, [
          { h: "URL", v: (r) => `<a class="url" href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a>` },
          { h: "Change", v: (r) => esc(r.change_type === "unknown" ? "hash missing (unknown)" : (r.change_type || "")) },
          { h: "Similarity", v: (r) => (r.change_type === "unknown" ? "—" : (Number(r.similarity || 0) >= 1 ? "100%" : "different")) },
          { h: "Old hash", v: (r) => `<code>${esc(String(r.old_hash || "").slice(0, 12))}…</code>` },
          { h: "New hash", v: (r) => `<code>${esc(String(r.new_hash || "").slice(0, 12))}…</code>` },
        ])}
        ${diffSection("Technology hints changed", list("tech_hints_changed"), [
          { h: "Host", v: (r) => esc(r.host) },
          { h: "Added", v: (r) => esc((r.added || []).join(", ")) },
          { h: "Removed", v: (r) => esc((r.removed || []).join(", ")) },
        ])}
      </section>`;
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>Scan diff</h2><p class="err">${esc(err.message)}</p>
        <a class="btn secondary" href="#/scan/${esc(id)}">← Back to scan</a></section>`;
    }
  }

  function renderScanTab(scan, tab) {
    switch (tab) {
      case "tls": return renderTLSContent(scan);
      case "nuclei": return renderNucleiContent(scan);
      case "params": return renderParamsContent(scan);
      case "secrets": return renderSecretsContent(scan);
      case "auth": return renderAuthContent(scan);
      case "evidence": return renderEvidenceContent(scan);
      case "modules": return renderModulesContent(scan);
      default: return renderHostsContent(scan);
    }
  }

  // ---- Evidence tab -------------------------------------------------------
  // Stored OpenAPI/Wayback evidence is fetched separately from the scan payload.
  // Collection is synchronous on the server (Wayback can take minutes) and the
  // verifier is a separate, explicit button because it sends GETs.
  const EVIDENCE_SOURCE_LABEL = {
    openapi: "OpenAPI",
    wayback: "Wayback",
    certspotter: "CT (Cert Spotter)",
    rapiddns: "RapidDNS",
    urlscan: "urlscan",
    commoncrawl: "Common Crawl",
  };

  function renderEvidenceContent(scan) {
    return `<div id="evidence-panel" data-scan="${esc(scan.id)}"><div class="muted">Loading evidence…</div></div>`;
  }

  async function fillEvidencePanel(id, force = false) {
    const panel = document.getElementById("evidence-panel");
    if (!panel) return;
    if (!force && state.evidenceData && state.evidenceData.scan_id === id) {
      paintEvidencePanel(panel, state.evidenceData);
      return;
    }
    panel.innerHTML = `<div class="muted">Loading evidence for this scan…</div>`;
    try {
      const data = await api(`/api/scans/${id}/evidence?limit=500`);
      if (!document.getElementById("evidence-panel")) return;
      state.evidenceData = data;
      const badge = document.querySelector('#scan-tabs button[data-tab="evidence"] .badge');
      if (badge) badge.textContent = String(data.summary?.total ?? 0);
      paintEvidencePanel(panel, data);
    } catch (err) {
      if (!document.getElementById("evidence-panel")) return;
      panel.innerHTML = `<p class="err">Evidence read failed: ${esc(err.message)}</p>`;
    }
  }

  function paintEvidencePanel(panel, data) {
    const rows = data.rows || [];
    const summary = data.summary || {};
    const bySource = summary.by_source || {};
    const sources = Object.keys(bySource).sort();
    const authAvailable = data.auth_configured === true;
    if (!authAvailable) state.evidenceUseAuth = false;
    const active = state.evidenceSource || "all";
    const visible = active === "all" ? rows : rows.filter((r) => r.source === active);
    const grouped = new Map();
    for (const row of visible) {
      const source = row.source || "(unknown)";
      if (!grouped.has(source)) grouped.set(source, []);
      grouped.get(source).push(row);
    }
    const sourceChips = ["all", ...sources].map((s) => {
      const label = s === "all" ? "All" : (EVIDENCE_SOURCE_LABEL[s] || s);
      const count = s === "all" ? (summary.total ?? rows.length) : (bySource[s] || 0);
      return `<button type="button" data-evsource="${esc(s)}" class="${active === s ? "active" : ""}">${esc(label)} <span class="badge count">${count}</span></button>`;
    }).join("");
    const escCell = (v, cap = 220) => esc(String(v || "").slice(0, cap));
    // An empty evidence table means two different things, and only one of
    // them is a finding: "nothing has been collected yet" is a missing click,
    // "collected and found nothing" is a result. Say which.
    const neverCollected = !summary.collected_at;
    const noHosts = summary.last_run_hosts === 0;
    const emptyState = neverCollected
      ? `<p class="muted">Nothing collected yet. Evidence is a separate, explicit pass — the scan does not collect it, because it reaches out to the target's spec endpoints and to public archives. Press <strong>Collect OpenAPI + targeted Wayback</strong> above.</p>`
      : noHosts
        ? `<p class="muted">Collected ${esc(String(summary.collected_at).slice(0, 19).replace("T", " "))} and there was nothing to work with: this scan has no responding in-scope host for the sources to query. That is an answer about the scan, not about the target.</p>`
        : `<p class="muted">Collected ${esc(String(summary.collected_at).slice(0, 19).replace("T", " "))} (${summary.collection_runs ?? 1} run(s), ${summary.last_run_rows ?? 0} row(s) last time) and it found nothing. That is a result: the sources had no spec or archived path for this target.</p>`;
    panel.innerHTML = `
      <div class="muted" style="margin-bottom:.75rem">
        Independent evidence stored verbatim. OpenAPI operations come from the host's own spec;
        Wayback rows are historical URLs, not proof they answer today. Verification is a separate,
        explicit GET/HEAD/OPTIONS pass under netguard and the scan's scope; non-GET operations use
        an OPTIONS probe, never the mutating verb.
      </div>
      <div class="counts">
        <span>total <strong>${summary.total ?? rows.length}</strong></span>
        <span>OpenAPI ops <strong>${summary.paths ?? 0}</strong> · unique <strong>${summary.unique_operations ?? "—"}</strong></span>
        <span>specs <strong>${summary.specs ?? 0}${summary.unique_specs != null ? ` (${summary.unique_specs} unique)` : ""}</strong></span>
        <span>Wayback URLs <strong>${summary.historical ?? 0}</strong></span>
        <span>verified <strong>${summary.verified ?? 0}</strong></span>
        <span>not found <strong>${summary.unverified ?? 0}</strong></span>
        <span>pending <strong>${summary.pending ?? 0}</strong></span>
      </div>
      <div class="actions" style="margin-bottom:.75rem">
        <button type="button" id="evidence-collect">Collect OpenAPI + targeted Wayback</button>
        <button type="button" class="secondary" id="evidence-verify" title="One GET/HEAD/OPTIONS per selected concrete path, sequentially at 1 req/s. Non-GET operations use OPTIONS. Templates with {...} are skipped. Only run on an authorized target.">Verify 20 unverified</button>
        <button type="button" class="secondary" id="evidence-refresh">Refresh</button>
        <label class="evidence-auth" title="${authAvailable ? "Use the scan's stored auth_config for OpenAPI discovery and verification. Form login runs if configured; public sources keep a clean client." : "This scan has no auth_config, so only a one-shot bearer token can authenticate the probe."}">
          <input type="checkbox" id="evidence-use-auth"${state.evidenceUseAuth ? " checked" : ""}${authAvailable ? "" : " disabled"}>
          use scan auth${authAvailable ? "" : " (none configured)"}
        </label>
        <label class="evidence-auth" title="One-shot bearer token: used for this request only and never stored. It takes precedence over the scan auth checkbox.">
          <input type="password" id="evidence-bearer" placeholder="one-shot bearer token (optional)" value="${esc(state.evidenceBearer)}" autocomplete="off" spellcheck="false">
        </label>
        <a class="btn secondary" href="/api/scans/${esc(data.scan_id)}/export?format=evidence">Export evidence</a>
      </div>
      <p class="muted" id="evidence-status"></p>
      <div class="filters" id="evidence-filters">${sourceChips}</div>
      ${visible.length ? [...grouped].map(([source, sourceRows], idx) => `
        <details class="uri-host"${idx === 0 ? " open" : ""}>
          <summary><strong>${esc(EVIDENCE_SOURCE_LABEL[source] || source)}</strong><span class="muted">${sourceRows.length} row${sourceRows.length === 1 ? "" : "s"}</span></summary>
          <div style="overflow:auto"><table>
            <thead><tr><th>kind</th><th class="hide-sm">method</th><th class="hide-sm">host</th><th>path / URL</th><th class="hide-sm">status</th><th class="hide-sm">verified</th><th class="hide-sm">title / note</th></tr></thead>
            <tbody>
              ${sourceRows.map((row) => {
                const target = row.url || (row.host && row.path ? `https://${row.host}${row.path}` : "");
                const label = row.kind === "path" ? `${row.method || ""} ${row.path || ""}`.trim() : (row.path || row.url || row.host || "");
                const link = target ? `<a class="url" href="${esc(target)}" target="_blank" rel="noopener">${escCell(label, 180)}</a>` : escCell(label, 180);
                const verified = row.verified === true
                  ? `<span class="badge ok">verified</span>`
                  : row.verified === false
                    ? `<span class="badge takeover">not found</span>`
                    : `<span class="muted">—</span>`;
                return `<tr>
                  <td>${esc(row.kind || "")}</td>
                  <td class="hide-sm">${esc(row.method || "")}</td>
                  <td class="hide-sm">${esc(row.host || "")}</td>
                  <td>${link}</td>
                  <td class="hide-sm">${row.status_code || "—"}</td>
                  <td class="hide-sm">${verified}</td>
                  <td class="hide-sm">${escCell(row.title || row.note || "", 180)}${row.note && row.title ? `<span class="muted"> · ${escCell(row.note, 100)}</span>` : ""}</td>
                </tr>`;
              }).join("")}
            </tbody>
          </table></div>
        </details>`).join("") : emptyState}
    `;
    panel.querySelector("#evidence-filters")?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-evsource]");
      if (!btn) return;
      state.evidenceSource = btn.getAttribute("data-evsource") || "all";
      paintEvidencePanel(panel, data);
    });
    panel.querySelector("#evidence-use-auth")?.addEventListener("change", (e) => {
      state.evidenceUseAuth = e.target.checked;
    });
    panel.querySelector("#evidence-bearer")?.addEventListener("input", (e) => {
      state.evidenceBearer = e.target.value;
    });
    panel.querySelector("#evidence-refresh")?.addEventListener("click", () => fillEvidencePanel(data.scan_id, true));
    panel.querySelector("#evidence-collect")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const status = panel.querySelector("#evidence-status");
      btn.disabled = true;
      btn.textContent = "Collecting… (Wayback can take minutes)";
      if (status) status.textContent = "Collecting OpenAPI and targeted Wayback evidence; this can take several minutes.";
      try {
        const res = await api(`/api/scans/${data.scan_id}/evidence/collect`, {
          method: "POST",
          body: JSON.stringify({
            sources: ["openapi", "wayback"],
            max_hosts: 25,
            wayback_limit: 200,
            wayback_delay_ms: 3000,
            use_auth: state.evidenceUseAuth,
            bearer_token: state.evidenceBearer.trim(),
          }),
        });
        showToast(`Collected ${res.collected ?? 0} evidence row(s)`, "ok");
        if (res.warnings?.length) showToast(res.warnings[0], "info");
        await fillEvidencePanel(data.scan_id, true);
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
        btn.textContent = "Collect OpenAPI + targeted Wayback";
        if (status) status.textContent = "";
      }
    });
    panel.querySelector("#evidence-verify")?.addEventListener("click", async (e) => {
      if (!(await uiConfirm("Verify evidence with non-mutating requests?", "Sends one GET/HEAD/OPTIONS per concrete path (up to 20), sequentially at 1 request/second, under netguard and this scan's scope. POST/PUT/PATCH/DELETE operations are probed with OPTIONS, never the mutating verb. Templates with {...} are skipped. Only run this on a target you are authorised to test."))) return;
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = "Verifying…";
      try {
        const res = await api(`/api/scans/${data.scan_id}/evidence/verify`, {
          method: "POST",
          body: JSON.stringify({ limit: 20, use_auth: state.evidenceUseAuth, bearer_token: state.evidenceBearer.trim() }),
        });
        showToast(`Checked ${res.checked ?? 0}: ${res.verified ?? 0} present, ${res.rejected ?? 0} not found, ${res.skipped ?? 0} skipped`, res.verified ? "ok" : "info");
        await fillEvidencePanel(data.scan_id, true);
      } catch (err) {
        showToast(err.message, "error");
        btn.disabled = false;
        btn.textContent = "Verify 20 unverified";
      }
    });
  }

  // §3.66: the scan payload is a shell. The two big row tables load once per
  // scan — through /secrets and /params — and then live in state.rowsCache,
  // keyed by scan id. Renderers ask rowsFor(); a missing set shows a loading
  // line and fires the fetch, and the view repaints on arrival.
  function rowsFor(scan, kind) {
    if (state.rowsCache.id !== scan.id) {
      ensureRows(scan, kind);
      return { rows: [], loading: true };
    }
    if (state.rowsCache[kind]) return { rows: state.rowsCache[kind], loading: false };
    if (!state.rowsCache[kind + "Loading"]) ensureRows(scan, kind);
    return { rows: [], loading: true };
  }

  async function ensureRows(scanOrID, kind) {
    const scanID = typeof scanOrID === "string" ? scanOrID : scanOrID.id;
    if (state.rowsCache.id === scanID && (state.rowsCache[kind] || state.rowsCache[kind + "Loading"])) return;
    if (state.rowsCache.id !== scanID) {
      state.rowsCache = { id: scanID, params: null, secrets: null, paramsLoading: false, secretsLoading: false, sourcenames: null, moduleexports: null, sourcenamesLoading: false, moduleexportsLoading: false, hosts: null, hostsLoading: false, paramsShowAll: false, secretsShowAll: false, hostsShowAll: false, sourcenamesShowAll: false, moduleexportsShowAll: false, badges: null, badgesLoading: false };
    }
    state.rowsCache[kind + "Loading"] = true;
    try {
      let res;
      if (kind === "params") res = await api(`/api/scans/${encodeURIComponent(scanID)}/params?all=1`);
      else if (kind === "sourcenames") res = await api(`/api/scans/${encodeURIComponent(scanID)}/source-names`);
      else if (kind === "moduleexports") res = await api(`/api/scans/${encodeURIComponent(scanID)}/module-exports`);
      else if (kind === "hosts") res = await api(`/api/scans/${encodeURIComponent(scanID)}/hosts`);
      else res = await api(`/api/scans/${encodeURIComponent(scanID)}/secrets`);
      if (state.rowsCache.id === scanID) {
        const field = kind === "params" ? "params" : kind === "sourcenames" ? "maps" : kind === "moduleexports" ? "rows" : kind === "hosts" ? "hosts" : "secrets";
        state.rowsCache[kind] = res[field] || [];
      }
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      state.rowsCache[kind + "Loading"] = false;
      if (state.currentScan?.id === scanID) paintScan(state.currentScan);
    }
  }

  // The Parameters badge has no in-payload count — the shell dropped the rows,
  // and crawl counts do not carry params — so it comes off the fingerprint
  // endpoint once per scan visit. The Secrets badge reads secret_rollup.rows,
  // which the shell always carries; no extra read there.
  async function loadBadges(scan) {
    if (state.rowsCache.id !== scan.id) return;
    if (state.rowsCache.badges || state.rowsCache.badgesLoading) return;
    state.rowsCache.badgesLoading = true;
    try {
      const fp = await api(`/api/scans/${encodeURIComponent(scan.id)}/fingerprint`);
      if (state.rowsCache.id === scan.id) {
        state.rowsCache.badges = { params: fp.params ?? 0 };
        if (state.currentScan?.id === scan.id) paintScan(scan);
      }
    } catch (err) {
      // A badge that cannot load shows the ellipsis; it never claims a number.
    } finally {
      state.rowsCache.badgesLoading = false;
    }
  }

  function paramBadge(scan) {
    if (state.rowsCache.id === scan.id) {
      if (state.rowsCache.badges) return state.rowsCache.badges.params ?? 0;
      if (state.rowsCache.params) return state.rowsCache.params.length;
    }
    return "…";
  }

  function secretBadge(scan) {
    if (state.rowsCache.id === scan.id && state.rowsCache.secrets) return state.rowsCache.secrets.length;
    return scan.secret_rollup?.rows ?? (scan.secrets || []).length;
  }

  // ---- Modules tab --------------------------------------------------------
  // The §3.78/§3.79 data: a source map's original identifiers, and the one-hop
  // export/import bindings the crawl resolved. Structure facts, not findings —
  // the value is attribution (which module a symbol lives in) for triage.
  function renderModulesContent(scan) {
    const sn = rowsFor(scan, "sourcenames");
    const me = rowsFor(scan, "moduleexports");
    const maps = sn.rows || [];
    const bindings = me.rows || [];
    const mapsShowAll = !!state.rowsCache.sourcenamesShowAll;
    const bindingsShowAll = !!state.rowsCache.moduleexportsShowAll;
    const mapsListed = mapsShowAll ? maps : maps.slice(0, 500);
    const bindingsListed = bindingsShowAll ? bindings : bindings.slice(0, 500);
    const mapsSection = sn.loading
      ? `<div class="muted">Loading source-map names…</div>`
      : maps.length === 0
        ? `<div class="muted">No source-map identifiers recorded — no crawled map carried a names[] array.</div>`
        : mapsListed.map((m) => `
          <details class="tls-host">
            <summary><strong>${esc(m.source_url)}</strong> — ${m.count} name(s)</summary>
            <div class="muted" style="word-break: break-word;">${esc((m.names || []).join(", "))}</div>
          </details>`).join("")
          + (!mapsShowAll && maps.length > 500 ? `<div class="muted" style="margin:0.5rem 0">Showing 500 of ${maps.length} source map(s) — <button type="button" class="secondary" data-expand-rows="sourcenames">Show all</button></div>` : "");
    const bindingsSection = me.loading
      ? `<div class="muted">Loading module bindings…</div>`
      : bindings.length === 0
        ? `<div class="muted">No module bindings recorded — the crawl did not resolve a webpack/vite module map on this estate.</div>`
        : `<div style="overflow:auto"><table>
            <thead><tr><th>Symbol</th><th>Defined in</th><th>Module</th><th>Imported by</th></tr></thead>
            <tbody>${bindingsListed.map((b) => `
              <tr>
                <td><code>${esc(b.exported_symbol)}</code></td>
                <td><a class="url" href="${esc(b.source_url)}" target="_blank" rel="noopener">${esc(b.source_url)}</a></td>
                <td>${esc(b.module_id || "")}</td>
                <td><a class="url" href="${esc(b.ref_url)}" target="_blank" rel="noopener">${esc(b.ref_url)}</a></td>
              </tr>`).join("")}</tbody>
          </table>${!bindingsShowAll && bindings.length > 500 ? `<div class="muted">Showing 500 of ${bindings.length} binding(s) — <button type="button" class="secondary" data-expand-rows="moduleexports">Show all</button></div>` : ""}</div>`;
    return `
      <section>
        <h3>Source-map identifiers</h3>
        <div class="muted" style="margin-bottom: 0.5rem;">The identifiers the pre-bundled code used — where a map names them, the bundle's minified labels have originals.</div>
        ${mapsSection}
        <h3 style="margin-top: 1.5rem;">Module bindings (one hop)</h3>
        <div class="muted" style="margin-bottom: 0.5rem;">Symbols a module exports and the module that imports them — same-host, one hop, no taint analysis.</div>
        ${bindingsSection}
      </section>`;
  }

  function renderSecretsContent(scan) {
    const payload = rowsFor(scan, "secrets");
    if (payload.loading) {
      return `<div class="muted">Loading secret rows…</div>`;
    }
    const secrets = payload.rows;
    const sevOrder = ["critical", "high", "medium", "low", "info"];
    const sevSel = Array.isArray(state.secretSeverity) ? state.secretSeverity : [state.secretSeverity || "all"];
    const sevSet = new Set(sevSel);
    const sevChips = sevSel.filter((s) => s !== "all" && s !== "live" && s !== "noise");
    const showAllSev = sevSet.has("all");
    const liveOnly = sevSet.has("live") && !showAllSev;
    const noiseOnly = sevSet.has("noise") && !showAllSev;
    const isSevDefault = !showAllSev && !liveOnly && !noiseOnly && sevChips.length === SECRET_SEV_DEFAULT.length && SECRET_SEV_DEFAULT.every((s) => sevChips.includes(s));
    const liveCount = secrets.filter((s) => s.verified === true).length;
    const noiseCount = secrets.filter((s) => s.type === "high_entropy_string").length;
    // One predicate, used by both views. The grouped-by-value view is the
    // default, and it used to render every distinct value regardless of the
    // selected severity — the chips repainted and the table never changed.
    const severityMatch = (s) => {
      if (showAllSev) return true;
      const sevOk = sevChips.length === 0 || sevChips.includes(s.severity);
      if (liveOnly) return sevOk && s.verified === true;
      if (noiseOnly) return sevOk && s.type === "high_entropy_string";
      return sevOk;
    };
    const visible = secrets.filter(severityMatch);
    const counts = {};
    for (const s of secrets) {
      const key = s.severity || "unknown";
      counts[key] = (counts[key] || 0) + 1;
    }
    // The value-level view: one value found in six bundles is one finding
    // seen six times. The stored table keeps one row per value and the
    // occurrence count records the places, so the reader gets the number that
    // means something.
    const rollup = scan.secret_rollup || {};
    const distinct = rollup.distinct_values ?? secrets.length;
    const signal = rollup.signal_values ?? 0;
    const noise = rollup.noise_values ?? 0;
    const places = rollup.places ?? 0;
    const byValue = new Map();
    for (const s of secrets) {
      const key = s.type + " " + s.value;
      if (!byValue.has(key)) byValue.set(key, { type: s.type, value: s.value, severity: s.severity, verified: s.verified, verify_detail: s.verify_detail, domain_count: s.domain_count || 0, files: new Set(), sources: [], occurrences: 0, symbol: "" });
      const entry = byValue.get(key);
      if (s.source_url) entry.files.add(s.source_url);
      if (entry.sources.length < 4) entry.sources.push(s.source_url);
      entry.occurrences += s.occurrences || 1;
      if (!entry.symbol && (s.enclosing_symbol_path || s.webpack_module_id)) entry.symbol = s.enclosing_symbol_path || s.webpack_module_id;
    }
    const distinctRows = [...byValue.values()];
    const groupByValue = state.secretGroup === "value";
    // The severity chips narrow the grouped view too; a distinct value carries
    // one severity, so the filter is exact.
    const visibleDistinct = distinctRows.filter(severityMatch);
    const listed = groupByValue ? visibleDistinct : visible;
    // Render cap (§3.106): the chips and counts describe the whole set; the DOM
    // renders the first 500 rows until the operator expands.
    const showAllSecrets = !!state.rowsCache.secretsShowAll;
    // The URL total comes from the scope summary: the URL rows are not in the
    // payload (§3.24) and reading urls.length here reported "0 URL(s)".
    const urlScope = scan.url_scope || {};
    const crawledURLs = urlScope.total ?? (scan.urls || []).length;

    const typeStats = new Map();
    for (const s of secrets) {
      const t = typeStats.get(s.type) || { rows: 0, live: 0, notConfirmed: 0, unchecked: 0, demoted: 0, unclassified: 0 };
      t.rows++;
      if (s.verified === true) t.live++;
      else if (s.verified === false) t.notConfirmed++;
      else t.unchecked++;
      const pol = s.policy_status || "";
      if (pol.startsWith("DEMOTED")) t.demoted++;
      else if (!pol || pol === "UNCLASSIFIED") t.unclassified++;
      typeStats.set(s.type, t);
    }
    const typeStatRows = [...typeStats.entries()].sort((a, b) => b[1].rows - a[1].rows).slice(0, 25);

    return `
      ${typeStatRows.length ? `
      <details class="param-section" style="margin-bottom:1rem">
        <summary><strong>Type telemetry</strong> <span class="muted">${typeStats.size} type(s) — this scan's per-detector field counts</span></summary>
        <div style="overflow:auto; margin-top: 0.5rem;">
          <table>
            <thead><tr><th>Type</th><th>Rows</th><th>live (verified)</th><th>not confirmed</th><th>never checked</th><th>triage-demoted</th><th>unclassified</th></tr></thead>
            <tbody>
              ${typeStatRows.map(([t, v]) => `<tr><td><code>${esc(t)}</code></td><td>${v.rows}</td><td>${v.live || '<span class="muted">—</span>'}</td><td>${v.notConfirmed || '<span class="muted">—</span>'}</td><td>${v.unchecked}</td><td>${v.demoted || '<span class="muted">—</span>'}</td><td>${v.unclassified || '<span class="muted">—</span>'}</td></tr>`).join("")}
            </tbody>
          </table>
        </div>
      </details>` : ""}
      <div class="muted" style="margin-bottom:1rem;">
        ${distinct} distinct value(s) extracted from crawled JavaScript and text responses, seen in
        ${places} place(s) across ${crawledURLs} URL(s). Values are stored
        verbatim so they can be copied and verified — the dashboard is loopback-only, but treat <code>data/</code> as sensitive.
        ${noise ? `<br><strong>${noise}</strong> of those values are unnamed high-entropy strings — mostly bundled constants.
        ${signal ? `<strong>${signal}</strong> ${signal === 1 ? "is" : "are"} typed provider findings worth a look.` : "None of the values is a typed provider finding."}` : ""}
      </div>
      ${secrets.length ? `
        <div class="filters">
          ${sevOrder.filter((s) => counts[s]).map((s) =>
            `<button type="button" data-ssev="${s}" class="${!showAllSev && !liveOnly && !noiseOnly && sevChips.includes(s) ? "active" : ""}">${s} <span class="badge count">${counts[s]}</span></button>`
          ).join("")}
          <button type="button" data-ssev="all" class="${showAllSev ? "active" : ""}">All <span class="badge count">${secrets.length}</span></button>
          ${liveCount ? `<button type="button" data-ssev="live" class="${liveOnly ? "active" : ""}" title="Only credentials the opt-in active verification confirmed live">live (verified) <span class="badge count">${liveCount}</span></button>` : ""}
          ${noiseCount ? `<button type="button" data-ssev="noise" class="${noiseOnly ? "active" : ""}" title="Only unnamed high-entropy strings — bundled constants and hashes, not typed credentials">noise <span class="badge count">${noiseCount}</span></button>` : ""}
          <button type="button" data-ssev="reset" class="${isSevDefault ? "active" : ""}" title="Back to the default critical/high/medium view">reset</button>
          <button type="button" data-sgroup="value" class="${groupByValue ? "active" : ""}" title="Group by the value instead of the row: one credential found in six bundles is one finding with six locations.">distinct values <span class="badge count">${distinct}</span></button>
        </div>
      ` : ""}
      ${!showAllSecrets && listed.length > 500 ? `<div class="muted" style="margin:0.5rem 0">Showing the first 500 row(s) of ${listed.length} — <button type="button" class="secondary" data-expand-rows="secrets">Show all (${listed.length - 500} remaining)</button></div>` : ""}
      <div class="actions" style="margin-bottom:0.75rem">
        <button type="button" class="secondary verify-secrets-now" data-scan="${esc(scan.id)}" title="Run the opt-in read-only live checks against this scan's stored credentials now (GitHub, Slack, Stripe, AWS pair, Google). Nothing is created, listed or deleted at the provider.">Verify Secrets Now</button>
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=secrets">Export all secrets (plain text)</a>
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=secrets-high" title="Critical and high severity rows only — verbatim values, for triage. For typed signal findings use “Export signal secrets”; for the full forensic dump use the export picker.">Export high-severity secrets</a>
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=secrets-signal" title="Typed provider findings only — the same set the rollup counts as signal. No unnamed entropy strings, no context guesses, nothing demoted.">Export signal secrets</a>
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=secrets-values">Export distinct values</a>
      </div>
      ${!secrets.length ? `<p class="muted">No secrets found yet. Secrets are only extracted during a URI crawl — start one from the URI crawl page.</p>`
        : !listed.length ? `<p class="muted">${liveOnly ? "No actively verified credentials in this scan — run a crawl with “verify secrets actively” enabled." : noiseOnly ? "No high-entropy noise rows in this scan." : "No secrets with this severity."}</p>`
        : `<div style="overflow:auto">
        <table>
          <thead><tr>
            <th>Type</th><th>Severity</th><th>Value</th><th class="hide-sm">Verified</th><th class="hide-sm">Entropy</th><th class="hide-sm" title="How sure the value is that credential. An unnamed high-entropy string has no such judgement — its entropy is in the column beside this one.">Confidence</th><th class="hide-sm" title="The symbol or module the value was found inside (triage metadata from the crawl).">Where</th><th>Source</th>
          </tr></thead>
          <tbody>
            ${groupByValue ? (showAllSecrets ? visibleDistinct : visibleDistinct.slice(0, 500)).map((s) => `
              <tr>
                <td>${esc(s.type)}</td>
                <td class="sev-${esc(s.severity || "")}">${esc(s.severity || "")}</td>
                <td class="secret-value"><code>${esc(s.value)}</code>${(s.type === "high_entropy_string" || s.type === "credential_in_url") && (s.domain_count || 0) >= 5 ? ` <span class="badge count" title="This value appears on ${s.domain_count} distinct scanned domains">×${s.domain_count} domains</span>` : ""}</td>
                <td class="hide-sm">${s.verified === true ? `<span class="badge sev-critical">live</span>` : s.verified === false ? `<span class="badge sev-low" title="${esc(s.verify_detail || "the check did not confirm the credential")}">not confirmed</span>` : `<span class="muted">—</span>`}</td>
                <td class="hide-sm">${s.occurrences} place(s)</td>
                <td class="hide-sm"></td>
                <td class="hide-sm">${s.symbol ? esc(s.symbol.length > 60 ? s.symbol.slice(0, 57) + "..." : s.symbol) : ""}</td>
                <td class="url-col">${s.sources.map((u) => `<a class="url" href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a>`).join("<br>")}</td>
              </tr>`).join("")
            : (showAllSecrets ? visible : visible.slice(0, 500)).map((s) => `
              <tr>
                <td>${esc(s.type)}</td>
                <td class="sev-${esc(s.severity)}">${esc(s.severity || "")}</td>
                <td class="secret-value"><code>${esc(s.value)}</code>${(s.type === "high_entropy_string" || s.type === "credential_in_url") && (s.domain_count || 0) >= 5 ? ` <span class="badge count" title="This value appears on ${s.domain_count} distinct scanned domains">×${s.domain_count} domains</span>` : ""}</td>
                <td class="hide-sm">${s.verified === true
                  ? `<span class="badge sev-critical">live</span>`
                  : s.verified === false
                    ? `<span class="badge sev-low" title="${esc(s.verify_detail || "the check did not confirm the credential")}">not confirmed</span>${s.verify_detail ? `<span class="muted"> ${esc(s.verify_detail)}</span>` : ""}`
                    : `<span class="muted">—</span>`}</td>
                <td class="hide-sm">${s.entropy ? Number(s.entropy).toFixed(2) : ""}</td>
                <td class="hide-sm">${s.type === "high_entropy_string" ? "" : esc(s.confidence || "")}</td>
                <td class="hide-sm">${esc(s.enclosing_symbol_path || s.webpack_module_id || "")}</td>
                <td class="url-col"><a class="url" href="${esc(s.source_url)}" target="_blank" rel="noopener">${esc(s.source_url)}</a>${s.line_number ? `<span class="muted"> :${s.line_number}</span>` : ""}${s.occurrences > 1 ? `<span class="muted"> · seen in ${s.occurrences} place(s)</span>` : ""}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`}
    `;
  }

  // enumDroppedNote describes the candidates the DNS check removed, and the
  // shape of the biggest family, so a reader can judge the noise instead of
  // taking a bare count on trust.
  function enumDroppedNote(dropped) {
    const n = dropped?.dropped || 0;
    if (!n) return "";
    let msg = `dropped ${n} candidate name(s) that carry a numeric label and do not exist in DNS`;
    const fam = (dropped.families || [])[0];
    if (fam) msg += ` — the largest family was ${fam.template} (${fam.dropped} names)`;
    if (dropped.unverified) msg += `; ${dropped.unverified} left unverified because the DNS lookup budget ran out`;
    return msg;
  }

  // renderEnumSources is the per-source view: how many records a source
  // returned, how many final names it contributed, and how many of those no
  // other source confirmed. Record counts alone cannot tell a source that
  // found the estate from one that returned the same name 5,000 times.
  function renderEnumSources(scan) {
    const e = scan.enum || {};
    const records = e.source_counts || {};
    const names = e.source_name_counts || {};
    const sole = e.source_sole_counts || {};
    // A source that quietly stops contributing is the one failure an
    // enumeration hides: nothing errors, the estate just gets less
    // corroborated than it was.
    const drops = e.source_drops || [];
    const dropFor = new Map(drops.map((d) => [d.source, d]));
    // How many of each source's names exist. The corroboration counts say how
    // many sources agreed, which is not the same thing.
    const resolves = e.source_resolves || {};
    const totals = e.source_totals || {};
    const durations = e.source_durations || {};
    const sources = [...new Set([...Object.keys(records), ...Object.keys(names)])].sort();
    if (!sources.length) return "";
    const fmtMs = (ms) => {
      if (!ms) return "—";
      if (ms < 1000) return `${ms}ms`;
      if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
      return `${Math.floor(ms / 60000)}m${Math.round((ms % 60000) / 1000)}s`;
    };
    return `
      <details class="param-section" style="margin-bottom:16px">
        <summary><strong>Enumeration sources</strong> <span class="muted">${sources.length} source(s)</span></summary>
        <div style="overflow:auto"><table>
          <thead><tr><th>source</th><th>records</th><th>names</th><th>sole</th><th>resolves</th><th>vs earlier</th><th class="hide-sm">time</th></tr></thead>
          <tbody>
            ${sources.map((s) => {
              const d = dropFor.get(s);
              const got = resolves[s];
              const want = totals[s];
              const resolveCell = want ? (got === undefined ? `<span class="muted">—</span>` : `${got} of ${want}`) : `<span class="muted">—</span>`;
              return `<tr${d ? ' class="row-warn"' : ""}>
              <td>${esc(s)}</td>
              <td>${records[s] ?? 0}</td>
              <td>${names[s] ?? "—"}</td>
              <td>${sole[s] ?? "—"}</td>
              <td>${resolveCell}</td>
              <td>${d ? `<span title="contributed ${d.current} names, against ${d.baseline} in the best of ${d.runs} earlier runs">${d.current} / ${d.baseline} ▼</span>` : "—"}</td>
              <td class="hide-sm">${fmtMs(durations[s])}</td>
            </tr>`;
            }).join("")}
          </tbody>
        </table></div>
        <p class="muted" style="margin:.5rem 0 0">names = final names this source contributed · sole = names no other source confirmed · resolves = of those names, how many exist in DNS · time = how long the source took</p>
        ${drops.length ? `<div class="scan-banner" role="alert" style="margin-top:.75rem"><span aria-hidden="true">⚠</span> ${drops.map((d) => esc(`source "${d.source}" contributed ${d.current} names, against ${d.baseline} in the best of ${d.runs} earlier runs — its upstream looks degraded`)).join("<br>")}</div>` : ""}
      </details>`;
  }

  function renderHostsContent(scan) {
    const liveCounts = scan.live?.counts || {};
    const enumCounts = scan.enum?.counts || {};
    const scope = scan.scope || {};
    // §3.106: the shell carries counts only — the full host rows (TLS info and
    // all) load here, once per scan visit, through the same rowsCache the
    // params and secrets tabs use.
    const payload = rowsFor(scan, "hosts");
    if (payload.loading) {
      return `<div class="muted">Loading host rows…</div>`;
    }
    const hosts = payload.rows;
    const excluded = scan.excluded || [];
    const inScopeAlive = scan.scope?.alive_in_scope ?? hosts.filter((h) => h.status === "alive" && !h.out_of_scope).length;
    const filtered = hosts.filter((h) => {
      if (state.filter === "all") return true;
      if (state.filter === "in_scope") return h.status === "alive" && !h.out_of_scope;
      if (state.filter === "out_of_scope") return h.out_of_scope;
      if (state.filter === "takeover") return h.takeover_vulnerable;
      return h.status === state.filter;
    });
    // A 3,500-host estate must not become 3,500 DOM rows: the cap keeps the
    // first paint fast and the button renders the rest (diff-page pattern).
    const showAllHosts = !!state.rowsCache.hostsShowAll;
    const renderHosts = showAllHosts ? filtered : filtered.slice(0, 500);

    return `
      ${renderEnumSources(scan)}
      <div class="scope-box">
        <label class="field">Out of scope hosts
          <textarea id="exclude-text" rows="5" placeholder="Paste numbered hosts to remove from the alive list&#10;1. staging.example.com&#10;2. old.example.com">${esc(arr(excluded).join("\n"))}</textarea>
        </label>
        <div class="actions">
          <button type="button" id="exclude-btn">Remove out of scope</button>
          <button type="button" class="secondary" id="clear-exclude-btn"${excluded.length ? "" : " disabled"}>Clear exclusions</button>
          <span class="muted">${excluded.length ? `${excluded.length} exclusion(s) saved` : "Exact hostname match after strip of 1. / bullets"}</span>
        </div>
      </div>
      <div class="filters" id="filters">
        ${["all", "alive", "in_scope", "out_of_scope", "dangling", "dns_only", "dead", "no_http", "takeover"].map((f) =>
          `<button type="button" data-f="${f}" class="${state.filter === f ? "active" : ""}">${f === "takeover" ? "Takeover" : f}</button>`
        ).join("")}
      </div>
      ${filtered.length > 500 && !showAllHosts ? `<div class="muted" style="margin:0.5rem 0">Showing the first 500 host row(s) of ${filtered.length} — <button type="button" class="secondary" data-expand-rows="hosts">Show all (${filtered.length - 500} remaining)</button></div>` : ""}
      <div style="overflow:auto">
        <table>
          <thead><tr>
            <th>host</th><th>status</th><th class="hide-sm">scope</th><th class="hide-sm">code</th><th class="hide-sm">cname</th><th class="hide-sm">takeover</th><th class="hide-sm">tech hints</th><th class="hide-sm">ips</th><th class="hide-sm">reason</th>
          </tr></thead>
          <tbody>
            ${renderHosts.length ? renderHosts.map((h) => `
              <tr class="${h.out_of_scope ? "oos" : ""}">
                <td>${esc(h.host)}</td>
                <td class="status-${esc(h.status)}">${esc(h.status)}</td>
                <td class="hide-sm">${h.out_of_scope ? "out" : "in"}</td>
                <td class="hide-sm">${h.code || ""}</td>
                <td class="hide-sm">${esc(h.cname || "")}</td>
                <td class="hide-sm">${h.takeover_vulnerable ? `<span class="badge takeover">${esc(h.takeover_provider)}</span>` : ""}</td>
                <td class="hide-sm">${arr(h.tech_hints).map(t => `<span class="tag">${esc(t)}</span>`).join(" ")}</td>
                <td class="hide-sm">${esc(arr(h.ips).join(", "))}</td>
                <td class="hide-sm">${esc(h.reason || "")}</td>
              </tr>`).join("") : `<tr><td colspan="9" class="muted">${hosts.length ? "No hosts in this filter" : (isTerminal(scan.status) ? "No live results" : "Waiting for results…")}</td></tr>`}
          </tbody>
        </table>
      </div>`;
  }
  

  function renderParamsContent(scan) {
    const payload = rowsFor(scan, "params");
    if (payload.loading) {
      return `<div class="muted">Loading parameter rows…</div>`;
    }
    const params = payload.rows;
    const urls = scan.urls || [];
    // The scan payload does not carry the URL rows (they are paged from their
    // own endpoint), so the count comes from the URL scope summary. Reading
    // urls.length here reported "0 URL(s)" on a scan that crawled 4,988.
    const urlScope = scan.url_scope || {};
    const crawledURLs = urlScope.total ?? urls.length;

    // Build a map of GraphQL endpoints from URLs
    const graphQLEndpoints = urls.filter(u => u.source && u.source.includes("graphql")).map(u => u.url);
    // The URL rows are not in the payload, so the GraphQL count comes from the
    // parameters the crawl extracted rather than from a URL list that is empty.
    const graphQLParams = params.filter(p => p.param_type === "graphql").length;

    const typeOrder = ["query", "body_json", "graphql", "path"];
    const typeLabels = {
      "query": "Query Parameters",
      "body_json": "Body JSON Parameters",
      "graphql": "GraphQL Fields",
      "path": "Path Parameters"
    };

    // Group params by type. Chip counts always describe the whole set, so switching
    // the type filter never changes the numbers on the chips.
    const paramsByType = {};
    for (const p of params) {
      if (!paramsByType[p.param_type]) {
        paramsByType[p.param_type] = [];
      }
      paramsByType[p.param_type].push(p);
    }

    const typeFilter = state.paramTypeFilter || "all";
    const boundFilter = state.paramBound || "all";
    const kindFilter = state.paramKind || "all";
    const boundCount = params.filter(p => p.bound).length;
    const kindCounts = {};
    for (const p of params) {
      const k = (p.value_kind || "").trim();
      if (k) kindCounts[k] = (kindCounts[k] || 0) + 1;
    }
    const kinds = Object.keys(kindCounts).sort();
    const visible = params.filter(p =>
      (typeFilter === "all" || p.param_type === typeFilter) &&
      (!state.paramVerifiedMethods || (p.http_method && p.http_method !== "?")) &&
      (boundFilter === "all" || (boundFilter === "bound" ? p.bound : !p.bound)) &&
      (kindFilter === "all" || (p.value_kind || "") === kindFilter));
    const typeSections = typeOrder.filter(t => paramsByType[t] && (typeFilter === "all" || typeFilter === t));

    // Group by the subdomain each parameter was found on, so everything belonging to
    // one host reads as a single unit instead of one flat list.
    // Render cap: the whole filtered set drives the chips; the DOM gets the
    // first 500 rows until the operator asks for the rest.
    const showAllParams = !!state.rowsCache.paramsShowAll;
    const renderParams = showAllParams ? visible : visible.slice(0, 500);
    const paramsByHost = new Map();
    for (const p of renderParams) {
      const host = p.host || "(unknown host)";
      if (!paramsByHost.has(host)) paramsByHost.set(host, []);
      paramsByHost.get(host).push(p);
    }
    const hostKeys = [...paramsByHost.keys()].sort();
    const groupByHost = state.paramGroup === "host";

    return `
      <div class="muted" style="margin-bottom: 1rem;">
        ${params.length} parameter(s) extracted from ${crawledURLs} URL(s)
        ${graphQLParams ? ` · <strong>${graphQLParams}</strong> GraphQL field(s) extracted` : (graphQLEndpoints.length ? ` · <strong>${graphQLEndpoints.length}</strong> GraphQL endpoint(s) detected` : "")}
      </div>
      ${params.length ? `
        <div class="filters" style="margin-bottom: 0.75rem;">
          <span class="muted" style="align-self: center;">Group by</span>
          <button type="button" data-pgroup="type" class="${groupByHost ? "" : "active"}">Type</button>
          <button type="button" data-pgroup="host" class="${groupByHost ? "active" : ""}">Subdomain <span class="badge count">${hostKeys.length}</span></button>
        </div>
        <div class="filters" style="margin-bottom: 0.75rem;">
          ${typeOrder.filter(t => paramsByType[t]).map(t =>
            `<button type="button" data-ptype="${t}" class="param-type-filter ${typeFilter === t ? "active" : ""}">${typeLabels[t] || t} <span class="badge count">${paramsByType[t].length}</span></button>`
          ).join("")}
          <button type="button" data-ptype="all" class="param-type-filter ${typeFilter === "all" ? "active" : ""}">All <span class="badge count">${params.length}</span></button>
          <button type="button" id="param-method-filter" class="param-type-filter ${state.paramVerifiedMethods ? "active" : ""}" title="Hide rows whose HTTP method was never determined (? unknown)">Verified Methods Only</button>
        </div>
        <div class="filters" style="margin-bottom: 0.75rem;">
          <span class="muted" style="align-self: center;">Binding</span>
          <button type="button" data-pbound="all" class="param-type-filter ${boundFilter === "all" ? "active" : ""}">All <span class="badge count">${params.length}</span></button>
          <button type="button" data-pbound="bound" class="param-bound-filter ${boundFilter === "bound" ? "active" : ""}">Bound <span class="badge count">${boundCount}</span></button>
          <button type="button" data-pbound="unbound" class="param-bound-filter ${boundFilter === "unbound" ? "active" : ""}">Unbound <span class="badge count">${params.length - boundCount}</span></button>
          ${kinds.length ? `<span class="muted" style="align-self: center; margin-left: 0.75rem;">Value kind</span>` : ""}
          ${kinds.map(k => `<button type="button" data-pkind="${esc(k)}" class="param-kind-filter ${kindFilter === k ? "active" : ""}">${esc(k)} <span class="badge count">${kindCounts[k]}</span></button>`).join("")}
          ${kindFilter !== "all" ? `<button type="button" data-pkind="all" class="param-kind-filter">Clear kind</button>` : ""}
        </div>
      ` : ""}
      ${!showAllParams && (visible.length > 500 || typeSections.some((t) => paramsByType[t] && paramsByType[t].length > 500)) ? `<div class="muted" style="margin:0.5rem 0">Showing the first 500 row(s) per list — <button type="button" class="secondary" data-expand-rows="params">Show all rows</button></div>` : ""}
      <div class="actions" style="margin-bottom: 0.75rem;">
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=params">Export all params</a>
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=params-wordlist">Export param wordlist</a>
        <a class="btn secondary" href="/api/scans/${esc(scan.id)}/export?format=secrets-high" title="Critical and high severity rows only — verbatim values, for triage. For typed signal findings use “Export signal secrets”; for the full forensic dump use the export picker.">Export high-severity secrets</a>
      </div>
      ${!params.length ? `<p class="muted">No parameters extracted yet. Run a URI crawl to discover parameters from JavaScript files.</p>`
        : !visible.length ? `<p class="muted">No parameters of this type.</p>`
        : groupByHost ? hostKeys.map(host => {
          const rows = paramsByHost.get(host);
          return `
        <details class="param-section" open>
          <summary><strong>${esc(host)}</strong> <span class="muted">(${rows.length} parameter${rows.length === 1 ? "" : "s"})</span></summary>
          <div style="overflow:auto; margin-top: 0.5rem;">
            <table>
              <thead><tr><th>Parameter</th><th>Type</th><th>Method</th><th>Endpoint</th><th>Skeleton</th><th>Bound</th><th>Kind</th><th>Places</th><th>Source URL</th><th></th></tr></thead>
              <tbody>
                ${rows.map(p => `
                  <tr>
                    <td><code>${esc(p.param_name)}</code></td>
                    <td>${esc(typeLabels[p.param_type] || p.param_type)}</td>
                    <td>${esc(p.http_method || "")}</td>
                    <td class="url-col">${p.endpoint ? `<code>${esc(p.endpoint)}</code>` : '<span class="muted">—</span>'}</td>
                    <td class="skel-col">${p.skeleton ? `<code>${esc(p.skeleton)}</code>` : '<span class="muted">—</span>'}</td>
                    <td>${p.bound ? "yes" : '<span class="muted">—</span>'}</td>
                    <td>${p.value_kind ? esc(p.value_kind) : '<span class="muted">—</span>'}</td>
                    <td>${p.occurrences || 1}</td>
                    <td class="url-col"><a class="url" href="${esc(p.source_url)}" target="_blank" rel="noopener">${esc(p.source_url)}</a></td>
                    <td class="curl-col">${paramRowActions(scan, p)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </details>`;
        }).join("")
        : typeSections.map(t => `
        <details class="param-section" open>
          <summary><strong>${typeLabels[t] || t}</strong> <span class="muted">(${paramsByType[t].length})</span></summary>
          <div style="overflow:auto; margin-top: 0.5rem;">
            <table>
              <thead><tr>
                <th>Host</th><th>Parameter</th><th>Method</th><th>Endpoint</th><th>Skeleton</th><th>Bound</th><th>Kind</th><th>Places</th><th>Source URL</th><th></th>
              </tr></thead>
              <tbody>
                ${(showAllParams ? paramsByType[t] : paramsByType[t].slice(0, 500)).map(p => `
                  <tr>
                    <td>${esc(p.host)}</td>
                    <td><code>${esc(p.param_name)}</code></td>
                    <td>${esc(p.http_method || "")}</td>
                    <td class="url-col">${p.endpoint ? `<code>${esc(p.endpoint)}</code>` : '<span class="muted">—</span>'}</td>
                    <td class="skel-col">${p.skeleton ? `<code>${esc(p.skeleton)}</code>` : '<span class="muted">—</span>'}</td>
                    <td>${p.bound ? "yes" : '<span class="muted">—</span>'}</td>
                    <td>${p.value_kind ? esc(p.value_kind) : '<span class="muted">—</span>'}</td>
                    <td>${p.occurrences || 1}</td>
                    <td class="url-col"><a class="url" href="${esc(p.source_url)}" target="_blank" rel="noopener">${esc(p.source_url)}</a></td>
                    <td class="curl-col">${paramRowActions(scan, p)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </details>
      `).join("")}
      ${graphQLEndpoints.length ? `
        <details class="param-section" open>
          <summary><strong>GraphQL Endpoints</strong> <span class="muted">(${graphQLEndpoints.length})</span></summary>
          <div style="overflow:auto; margin-top: 0.5rem;">
            <table>
              <thead><tr><th>Endpoint</th></tr></thead>
              <tbody>
                ${graphQLEndpoints.map(url => `<tr><td><a class="url" href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a></td></tr>`).join("")}
              </tbody>
            </table>
          </div>
        </details>
      ` : ""}
    `;
  }

  function renderTLSContent(scan) {
    // §3.106: TLS facts ride the host rows the shell no longer carries;
    // the tab shares the Hosts tab's cached fetch.
    const payload = rowsFor(scan, "hosts");
    if (payload.loading) {
      return `<div class="muted">Loading host rows…</div>`;
    }
    const hosts = payload.rows;
    const tlsHosts = hosts.filter(h => h.tls_info);

    return `
      <div class="muted" style="margin-bottom: 1rem;">
        ${tlsHosts.length} host(s) with TLS info out of ${hosts.length} total hosts
      </div>
      ${tlsHosts.length ? tlsHosts.map(h => {
        const tls = h.tls_info;
        const certs = tls.certificates || [];
        return `
          <details class="tls-host" open>
            <summary><strong>${esc(h.host)}</strong> — ${esc(tls.version)} · ${esc(tls.cipher_suite)} · ${tls.valid ? "<span class='ok'>Valid</span>" : "<span class='err'>Invalid</span>"}</summary>
            <div class="muted">JA4S (wire): ${esc(tls.ja4s || "N/A")} | Client config hash (not JA3): ${esc(tls.client_config_sha256 || tls.ja3 || "N/A")}</div>
            <div class="muted">ServerHello hash: ${esc(tls.server_hello_sha256 || tls.ja3s || "N/A")} | Handshake: ${esc((tls.handshake_ms ?? tls.handshake_time ?? "—") + "ms")}</div>
            <div class="muted">ALPN: ${esc(tls.alpn?.join(", ") || "N/A")} | OCSP Stapling: ${tls.ocsp_stapling ? "Yes" : "No"} | TLS Ticket: ${tls.tls_ticket ? "Yes" : "No"} | ECH: ${h.ech_adserved ? "advertised" : "not advertised"}</div>
            ${tls.error ? `<div class="err">${esc(tls.error)}</div>` : ""}
            ${certs.length ? `
              <details>
                <summary>Certificates (${certs.length})</summary>
                ${certs.map(c => `
                  <details>
                    <summary>${esc(c.subject)} — ${c.is_expired ? "<span class='err'>EXPIRED</span>" : (c.is_expiring_soon ? "<span class='warn'>Expiring Soon</span>" : "<span class='ok'>Valid</span>")}</summary>
                    <div class="muted">Issuer: ${esc(c.issuer)}</div>
                    <div class="muted">Serial: ${esc(c.serial_number)}</div>
                    <div class="muted">Not Before: ${esc(c.not_before)} | Not After: ${esc(c.not_after)} (${c.days_until_expiry} days)</div>
                    <div class="muted">SANs: ${esc(arr(c.dns_names).join(", "))}</div>
                    <div class="muted">Key: ${esc(c.public_key_algorithm)} ${c.public_key_size} bits | Sig: ${esc(c.signature_algorithm)}</div>
                    <div class="muted">SHA256: ${esc(c.sha256_fingerprint)}</div>
                    <div class="muted">Key Usage: ${esc(arr(c.key_usage).join(", "))}</div>
                    <div class="muted">Ext Key Usage: ${esc(arr(c.ext_key_usage).join(", "))}</div>
                  </details>
                `).join("")}
              </details>
            ` : ""}
          </details>
        `;
      }).join("") : `<p class="muted">No TLS data available. Run a scan with live check enabled.</p>`}
    `;
  }

  function renderNucleiContent(scan) {
    const nuclei = scan.nuclei;
    const results = scan.nuclei_results || [];
    const prog = scan.progress || {};
    const nucleiRunning = scan.status === "crawling" &&
      prog.stage === "nuclei" && results.length === 0;
    const nucOpts = scan.options && scan.options.nuclei ? scan.options.nuclei : null;
    const optsLine = nucOpts
      ? `<div class="muted" style="margin-bottom:0.5rem">Configured: ${esc(JSON.stringify(nucOpts))}</div>`
      : "";
    const nucleiSkipped = scan.options?.skip_nuclei === true;
    // A pass that was cut short is not a pass that found nothing. The stage
    // says so in the scan's warnings; this tab must not contradict it.
    const cutShort = (scan.warnings || []).find((w) => /nuclei stage cut short/i.test(w));

    return `
      ${optsLine}
      ${nucleiSkipped ? `<p class="muted" style="margin-bottom:0.75rem">Nuclei was skipped for this scan (opted out at start or on the URI page). Crawl data, URLs, parameters and secrets are unaffected.</p>` : ""}
      ${nucleiRunning ? `<p class="muted" style="margin-bottom:0.75rem"><strong>Nuclei running.</strong> ${esc(prog.message || "Scanning prioritized URLs…")} Results appear here when the pass finishes (batch save — nothing streams into this tab mid-run). Default cap: 8 prioritised URLs unless the scan is unlimited; stage timeout ~15 minutes.</p>` : ""}
      ${cutShort ? `<div class="scan-banner" role="alert" style="margin-bottom:0.75rem"><span aria-hidden="true">⚠</span> ${esc(cutShort)} — an unfinished pass is not evidence that there is nothing to find.</div>` : ""}
      <div class="muted" style="margin-bottom: 1rem;">
        ${results.length} finding(s) — ${nuclei ? JSON.stringify(nuclei.severities || {}) : "N/A"}${nuclei?.matches > results.length ? ` · ${nuclei.matches} raw match(es)` : ""}
      </div>
      ${results.length ? `
        <div class="filters">
          ${["all", "critical", "high", "medium", "low", "info"].map(s =>
            `<button type="button" data-sev="${s}" class="${state.nucleiSeverity === s ? "active" : ""}">${s}</button>`
          ).join("")}
        </div>
        <div style="overflow:auto">
          <table>
            <thead><tr>
              <th>Severity</th><th>Template</th><th>Host</th><th>Matched At</th><th>Matcher</th><th>Type</th>
            </tr></thead>
            <tbody>
              ${results.filter(r => state.nucleiSeverity === "all" || state.nucleiSeverity === r.severity).map(r => `
                <tr class="sev-${esc(r.severity)}">
                  <td><span class="sev-badge sev-${esc(r.severity)}">${esc(r.severity || "info")}</span></td>
                  <td>${esc(r.template_id || r.template)}</td>
                  <td>${esc(r.host)}</td>
                  <td>${esc(r.matched_at)}</td>
                  <td>${esc(r.matcher_name)}</td>
                  <td>${esc(r.type)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      ` : `<p class="muted">${cutShort
        ? "The pass was cut short before it finished, so this list is empty because the scan did not complete — not because the target is clean."
        : "No Nuclei findings. Run a scan with live check and crawl to trigger Nuclei scanning."}</p>`}
    `;
  }

  // ---- Authorization (VDP discovery) --------------------------------------
  // Answers "what authorises testing this domain": the target's own
  // security.txt and the policy it names, the platform scope dumps (HackerOne,
  // Bugcrowd, Intigriti, YesWeHack), the disclose.io registry, and a bounded
  // own-site probe that runs only when nothing else was found. Records are
  // stored verbatim server-side and are evidence, not a substitute for
  // reading the linked policy.
  const AUTH_VERDICT_LABEL = {
    platform: "platform programme found",
    own: "own disclosure policy found",
    none: "nothing found (all layers read)",
    unknown: "unverified — a discovery layer was blocked",
  };

  function renderAuthContent(scan) {
    return `<div id="auth-panel" data-domain="${esc(scan.domain)}"><div class="muted">Loading authorisation record…</div></div>`;
  }

  async function fillAuthPanel(domain, refresh) {
    const panel = document.getElementById("auth-panel");
    if (!panel) return;
    if (!refresh && state.authData && state.authData.domain === domain) {
      paintAuthPanel(panel, state.authData.payload);
      return;
    }
    panel.innerHTML = `<div class="muted">Discovering what authorises testing of <strong>${esc(domain)}</strong>…</div>
      <p class="muted" style="margin-top:.5rem">Reads the domain's security.txt and policy pages, matches the cached platform scope dumps and the disclose.io registry, and probes the standard disclosure paths only when nothing else is found. A first lookup can take a minute; the record is stored locally.</p>`;
    try {
      const data = await api(`/api/vdp/${encodeURIComponent(domain)}${refresh ? "?refresh=1" : ""}`);
      if (!document.getElementById("auth-panel")) return; // view moved on
      state.authData = { domain, payload: data };
      paintAuthPanel(panel, data);
    } catch (err) {
      panel.innerHTML = `<p class="err">Lookup failed: ${esc(err.message)}</p>`;
    }
  }

  function paintAuthPanel(panel, data) {
    panel.innerHTML = renderAuthRecord(data);
    panel.querySelector("#auth-refresh")?.addEventListener("click", () => fillAuthPanel(data.domain, true));
    panel.querySelector("#policy-draft-btn")?.addEventListener("click", loadPolicyDraft);
  }

  function renderAuthRecord(data) {
    const rec = data.record || {};
    const verdict = data.verdict || "unknown";
    const st = rec.security_txt || null;
    const programs = rec.programs || [];
    const policies = rec.policy_pages || [];
    const probe = rec.probe || [];
    const datasets = rec.datasets || [];
    const notes = rec.notes || [];
    return `
      <div style="margin-bottom:.75rem">
        <span class="auth-verdict ${esc(verdict)}">${esc(AUTH_VERDICT_LABEL[verdict] || verdict)}</span>
        <span class="muted"> · ${esc(data.domain)} · fetched ${esc(fmtTime(data.fetched_at))} · ${data.source === "live" ? "just discovered" : "stored record"}</span>
        <button type="button" class="secondary" id="auth-refresh" style="margin-left:.5rem" title="Re-run the whole discovery pass now">Check again</button>
      </div>
      <p class="muted">Fetched text is evidence, never instruction: quote the policy, and treat scope as what the policy says, not what this page implies.</p>
      ${rec.security_txt_error ? `<p class="err">security.txt could not be read: ${esc(rec.security_txt_error)}</p>` : ""}
      ${notes.length ? `<ul class="muted auth-notes">${notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>` : ""}
      <h3>security.txt</h3>
      ${st ? `
        <table>
          <tbody>
            <tr><th style="width:8rem">Source</th><td><a href="${esc(st.source_url)}" target="_blank" rel="noopener">${esc(st.source_url)}</a></td></tr>
            ${st.policy ? `<tr><th>Policy</th><td><a href="${esc(st.policy)}" target="_blank" rel="noopener">${esc(st.policy)}</a></td></tr>` : ""}
            ${(st.contacts || []).length ? `<tr><th>Contact</th><td>${st.contacts.map(esc).join("<br>")}</td></tr>` : ""}
            ${st.expires ? `<tr><th>Expires</th><td>${esc(st.expires)}</td></tr>` : ""}
            ${st.canonical ? `<tr><th>Canonical</th><td>${esc(st.canonical)}</td></tr>` : ""}
          </tbody>
        </table>
        <details><summary class="muted">Raw security.txt</summary><pre class="auth-raw">${esc(st.raw)}</pre></details>
      ` : `<p class="muted">No usable security.txt found (RFC 9116 well-known and root locations, https then http).</p>`}
      <h3>Platform programmes</h3>
      ${programs.length ? `
        <table>
          <thead><tr><th>Platform</th><th>Programme</th><th>State</th><th>Bounty</th><th>Matched scope / associations</th></tr></thead>
          <tbody>
            ${programs.map((p) => `
              <tr>
                <td>${esc(p.platform)}</td>
                <td>${p.url ? `<a href="${esc(p.url)}" target="_blank" rel="noopener">${esc(p.name || p.handle || p.url)}</a>` : esc(p.name || p.handle || "")}</td>
                <td>${esc(p.state || "")}</td>
                <td>${p.offers_bounties ? `<span class="badge ok">bounty</span>` : `<span class="muted">VDP</span>`}</td>
                <td>${(p.matched || []).map((m) => `<span class="badge ${m.kind === "out-of-scope" ? "takeover" : "count"}">${esc(m.identifier)} · ${esc(m.kind)}</span>`).join(" ")}</td>
              </tr>`).join("")}
          </tbody>
        </table>
        <p class="muted">Association kinds (<code>securitytxt</code>, <code>policy-host</code>, <code>name</code>) are registry leads from disclose.io, not scope claims. <code>out-of-scope</code> means the programme explicitly excludes that name.</p>
      ` : `<p class="muted">No cached platform programme matched this domain.</p>`}
      <h3>Policy documents</h3>
      ${policies.length ? policies.map((pp) => `
        <details class="auth-policy">
          <summary>
            <span class="badge count">${esc(pp.source || "policy")}</span>
            <a href="${esc(pp.url)}" target="_blank" rel="noopener">${esc(pp.url)}</a>
            <span class="muted">${pp.status ? `HTTP ${pp.status}` : "no response"} · ${(pp.raw || "").length} bytes${pp.note ? ` · ${esc(pp.note)}` : ""}</span>
          </summary>
          ${pp.raw ? `<pre class="auth-raw">${esc(pp.raw)}</pre>` : ""}
        </details>`).join("")
      : `<p class="muted">No policy document was fetched.</p>`}
      ${probe.length ? `
        <h3>Own-site probe</h3>
        <table>
          <thead><tr><th>Path</th><th>Status</th><th>Note</th></tr></thead>
          <tbody>
            ${probe.map((h) => `
              <tr>
                <td>${h.status ? `<a href="${esc(h.url)}" target="_blank" rel="noopener">${esc(h.url)}</a>` : esc(h.url)}</td>
                <td>${h.status || "—"}</td>
                <td class="muted">${esc(h.note || "")}</td>
              </tr>`).join("")}
          </tbody>
        </table>
        ${probe.filter((h) => h.raw).map((h) => `
          <details class="auth-policy"><summary class="muted">${esc(h.url)}</summary><pre class="auth-raw">${esc(h.raw)}</pre></details>`).join("")}
      ` : ""}
      ${datasets.length ? `
        <h3>Scope dump freshness</h3>
        <table>
          <thead><tr><th>Platform</th><th>Cache file</th><th>Cached at</th><th>Bytes</th><th>Issue</th></tr></thead>
          <tbody>
            ${datasets.map((d) => `
              <tr>
                <td>${esc(d.platform)}</td>
                <td class="muted">${esc(String(d.file || "").split("/").pop())}</td>
                <td>${esc(d.mod_time ? fmtTime(d.mod_time) : "")}</td>
                <td>${d.bytes || 0}</td>
                <td class="muted">${esc(d.error || "")}</td>
              </tr>`).join("")}
          </tbody>
        </table>` : ""}
      <h3>Harness policy draft</h3>
      <div id="policy-draft" class="policy-draft" data-domain="${esc(data.domain)}">
        <p class="muted">Draft a reviewable policy boundary from this record: an estate-default scope, out-of-scope entries from the platform scope and the mined policy text, and the standard restrictions. Drafting here writes nothing; approving writes the file. A GUI scan start also auto-drafts a read-only copy when it reaches live probing.</p>
        <button type="button" id="policy-draft-btn">Draft policy for ${esc(data.domain)}</button>
      </div>
    `;
  }

  // ---- Harness policy draft ----------------------------------------------
  // The dashboard drafts; the operator approves; approving writes the policy
  // file the Pi gate loads on /jsscan-policy. The agent never writes it.
  async function loadPolicyDraft() {
    const box = document.getElementById("policy-draft");
    if (!box) return;
    const domain = box.dataset.domain;
    box.innerHTML = `<div class="muted">Drafting a policy for ${esc(domain)}…</div>`;
    let data;
    try {
      data = await api(`/api/policy/proposal?domain=${encodeURIComponent(domain)}`);
    } catch (err) {
      box.innerHTML = `<p class="err">Draft failed: ${esc(err.message)}</p>`;
      return;
    }
    if (!document.getElementById("policy-draft")) return; // view moved on
    paintPolicyDraft(box, data);
  }

  function paintPolicyDraft(box, data) {
    const entries = data.entries || [];
    const notes = data.notes || [];
    box.innerHTML = `
      <p class="muted">${data.has_record
        ? "Drafted from the stored authorisation record and the estate. Edit anything below before approving — the machine block is what the gate parses."
        : `<span class="err">No stored authorisation record for this domain — the draft carries estate defaults only. Use “Check again” above first for a record-backed draft.</span>`}</p>
      <div class="policy-prov">
        ${entries.map((e) => `<div><span class="badge ${e.section === "out" ? "takeover" : "count"}">${esc(e.section)}</span> <code>${esc(e.value)}</code> <span class="muted">— ${esc(e.provenance)}</span></div>`).join("")}
      </div>
      ${notes.length ? `<ul class="muted auth-notes">${notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>` : ""}
      <textarea id="policy-draft-text" rows="22" spellcheck="false" aria-label="policy draft">${esc(data.proposal)}</textarea>
      <div class="policy-actions">
        <button type="button" id="policy-approve">Approve &amp; write ${esc(data.policy_path)}</button>
        <button type="button" class="secondary" id="policy-copy">Copy draft</button>
        ${data.has_current ? `<span class="muted">Existing file is replaced; its previous content is kept as <code>${esc(data.policy_path)}.prev</code>.</span>` : ""}
      </div>
      <p class="muted" id="policy-approve-result"></p>
      <p class="muted">Approving writes the file above; <code>/jsscan-policy</code> in Pi then loads it — that load is the gate-open moment, and the model can never write this file itself.</p>
    `;
    const result = box.querySelector("#policy-approve-result");
    const flash = (html) => { if (result) result.innerHTML = html; };
    box.querySelector("#policy-copy")?.addEventListener("click", async () => {
      const ta = document.getElementById("policy-draft-text");
      if (!ta) return;
      try {
        await navigator.clipboard.writeText(ta.value);
        flash("Draft copied to the clipboard.");
      } catch {
        ta.select();
        flash("Clipboard unavailable — the text is selected; press Ctrl+C.");
      }
    });
    box.querySelector("#policy-approve")?.addEventListener("click", () => approvePolicyDraft(data));
  }

  async function approvePolicyDraft(data) {
    const ta = document.getElementById("policy-draft-text");
    const result = document.getElementById("policy-approve-result");
    if (!ta || !ta.value.trim()) return;
    if (!window.confirm(`Write the draft to ${data.policy_path}? An existing file is kept as .prev.`)) return;
    if (result) result.textContent = "Writing…";
    try {
      const out = await api("/api/policy/approve", { method: "POST", body: JSON.stringify({ domain: data.domain, text: ta.value }) });
      if (result) result.innerHTML = `Written <code>${esc(out.path)}</code> — ${out.bytes} bytes, sha256 <code>${esc(String(out.sha256 || "").slice(0, 12))}…</code>${out.backup ? `; previous kept at <code>${esc(out.backup)}</code>` : ""}. Load it in Pi with <code>/jsscan-policy</code>.`;
    } catch (err) {
      if (result) result.innerHTML = `<span class="err">Write failed: ${esc(err.message)}</span>`;
    }
  }

  async function renderSignals(id) {
    closeES();
    app.innerHTML = `<section class="panel"><h2>Signals</h2><div class="muted">Loading…</div></section>`;
    let domain = "";
    let findings = [];
    try {
      const res = await api(`/api/scans/${id}`);
      domain = res.domain || "";
    } catch (err) { domain = ""; }
    try {
      const res = await api(`/api/scans/${id}/findings`);
      findings = res.findings || [];
      state.signalRollup = res.rollup || [];
      domain = res.domain || domain;
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>Signals</h2><p class="err">${esc(err.message)}</p></section>`;
      return;
    }
    const parts = hashParts();
    if (parts[0] !== "scan" || parts[1] !== id || parts[2] !== "signals") return;
    state.signalRows = findings.slice().sort((a, b) => (b.score || 0) - (a.score || 0));
    state.signalDomain = domain;
    state.signalFilter = state.signalFilter || "all";
    paintSignals(id);
  }

  // paintSignals renders four sections:
  //   1. Estate-wide  -- the server rollup (GET /findings, field "rollup"): one row per
  //      (kind, evidence) pattern seen on >=3 distinct hosts, with its blast radius
  //      (hosts and URLs). These are the systemic issues.
  //   2. Findings     -- score >= 50 (medium / high / confirmed); individually actionable.
  //   3. Hygiene      -- score < 50 (low / info); baseline census shown below findings.
  //   4. Changes      -- delta rows: what this run added versus the previous completed
  //      scan. Bookkeeping, never counted in the tiers above; each carries the severity
  //      of the thing it reports.
  // The kind filter buttons narrow all four sections simultaneously.
  // Confirmed findings carry the exact GET that proved them in their URL column.
  function paintSignals(id) {
    const rows = state.signalRows || [];
    const rollup = state.signalRollup || [];
    const domain = state.signalDomain || "";
    const filter = state.signalFilter || "all";

    // Filter-button counts (raw, pre-section split)
    const counts = {};
    rows.forEach((r) => { counts[r.kind] = (counts[r.kind] || 0) + 1; });
    const kinds = Object.keys(counts).sort();

    // Kind-filtered view for the individual-row sections. Delta rows are a change
    // feed, not findings: they stay out of the Findings/Hygiene split and render as
    // their own Changes section.
    const shown = filter === "all" ? rows : rows.filter((r) => r.kind === filter);
    const shownFindings = shown.filter((r) => r.kind !== "delta" && (r.score || 0) >= 50);
    const shownHygiene  = shown.filter((r) => r.kind !== "delta" && (r.score || 0) < 50);
    const shownChanges  = shown.filter((r) => r.kind === "delta");

    // Estate-wide: the server rollup — same (kind, evidence) on >=3 hosts, already
    // ordered by blast radius; the kind filter narrows which patterns are displayed.
    const shownEstate = filter === "all" ? rollup : rollup.filter((e) => e.kind === filter);

    const sevClass = (s) => s === "high" ? "sev-critical" : s === "medium" ? "sev-high" : s === "low" ? "sev-low" : "sev-info";

    // Shared row renderer used by both Findings and Hygiene sections
    function rowsTable(frows) {
      if (!frows.length) return "";
      return `<div style="overflow:auto"><table>
        <thead><tr><th>Score</th><th>Kind</th><th>Severity</th><th class="hide-sm">Host</th><th>URL / evidence</th><th class="hide-sm">Detail</th></tr></thead>
        <tbody>
          ${frows.map((r) => `
            <tr>
              <td><strong>${r.score}</strong></td>
              <td>${esc(r.kind)}${r.param ? ` <span class="muted">(${esc(r.param)})</span>` : ""}</td>
              <td><span class="badge ${sevClass(r.severity)}">${esc(r.severity)}</span></td>
              <td class="hide-sm">${esc(r.host || "")}</td>
              <td class="url-col">${r.url ? `<a class="url" href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a>` : ""}${r.evidence ? `<div class="muted">${esc(r.evidence)}</div>` : ""}</td>
              <td class="hide-sm muted">${esc(r.detail || "")}</td>
            </tr>`).join("")}
        </tbody>
      </table></div>`;
    }

    app.innerHTML = `
      <section class="panel">
        <div class="actions" style="margin-bottom:0.75rem">
          <a class="btn secondary" href="#/scan/${esc(id)}">&#8592; Scan</a>
          ${rows.length ? `<a class="btn secondary" href="/api/scans/${esc(id)}/report" target="_blank" rel="noopener">Markdown report</a>` : ""}
        </div>
        <h2>Signals &#8212; ${esc(domain)}</h2>
        <div class="muted" style="margin-bottom:1rem;">
          ${rows.length
            ? `${rows.length} finding(s) across ${kinds.length} kind(s). Passive findings were read from responses already fetched; confirmed findings carry the exact GET that proved them.`
            : "No findings recorded for this scan. Passive findings appear after a crawl &#8212; turn <strong>confirm signals (active)</strong> on in Advanced Options to add the confirmation requests."}
        </div>
        ${rows.length ? `
        <div class="filters" id="signal-filters">
          <button type="button" data-sig="all" class="${filter === "all" ? "active" : ""}">All <span class="badge count">${rows.length}</span></button>
          ${kinds.map((k) => `<button type="button" data-sig="${esc(k)}" class="${filter === k ? "active" : ""}">${esc(k)} <span class="badge count">${counts[k]}</span></button>`).join("")}
        </div>

        ${shownEstate.length ? `
        <div style="margin:1.4rem 0 0.5rem">
          <strong>Estate-wide</strong>
          <span class="muted" style="font-size:0.85em"> &#8212; same finding across &ge;3 hosts &middot; ${shownEstate.length} pattern(s)</span>
        </div>
        <div style="overflow:auto"><table>
          <thead><tr><th>Hosts</th><th>Kind</th><th>Severity</th><th>Evidence</th><th class="hide-sm">Detail</th></tr></thead>
          <tbody>
            ${shownEstate.map((e) => `
              <tr>
                <td><strong title="${esc(arr(e.hosts).join(", "))}">x${e.hosts.length}</strong>${e.urls > 0 ? ` <span class="muted">&#183; ${e.urls} URL(s)</span>` : ""}</td>
                <td>${esc(e.kind)}</td>
                <td><span class="badge ${sevClass(e.severity)}">${esc(e.severity)}</span></td>
                <td class="muted">${esc(e.evidence)}</td>
                <td class="hide-sm muted">${esc(e.detail || "")}</td>
              </tr>`).join("")}
          </tbody>
        </table></div>` : ""}

        ${shownFindings.length ? `
        <div style="margin:1.4rem 0 0.4rem">
          <strong>Findings</strong>
          <span class="muted" style="font-size:0.85em"> &#8212; score &ge; 50 &middot; ${shownFindings.length} row(s)</span>
        </div>
        ${rowsTable(shownFindings)}` : ""}

        ${shownHygiene.length ? `
        <div style="margin:1.4rem 0 0.4rem">
          <strong>Hygiene</strong>
          <span class="muted" style="font-size:0.85em"> &#8212; score &lt; 50 &middot; ${shownHygiene.length} row(s) &middot; low/info baseline</span>
        </div>
        ${rowsTable(shownHygiene)}` : ""}

        ${shownChanges.length ? `
        <div style="margin:1.4rem 0 0.4rem">
          <strong>Changes</strong>
          <span class="muted" style="font-size:0.85em"> &#8212; delta rows &middot; new since the previous completed scan &middot; ${shownChanges.length} row(s)</span>
        </div>
        ${rowsTable(shownChanges)}` : ""}

        ${!shown.length ? `<p class="muted">No findings of this kind &#8212; switch back to "All".</p>` : ""}
        ` : ""}
      </section>`;

    app.querySelectorAll("#signal-filters button").forEach((btn) => btn.addEventListener("click", () => {
      state.signalFilter = btn.getAttribute("data-sig");
      paintSignals(id);
    }));
  }
  async function renderAuthDiff(id) {
    closeES();
    app.innerHTML = `<section class="panel"><h2>Auth diff</h2><div class="muted">Loading…</div></section>`;
    let domain = "";
    let rows = [];
    let hasSecondary = false;
    try {
      const d = await api(`/api/scans/${id}`);
      domain = d.domain;
      hasSecondary = !!(d.options && d.options.secondary_auth);
    } catch (err) { domain = ""; }
    try {
      rows = await api(`/api/scans/${id}/authdiff`);
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>Auth diff</h2><p class="err">${esc(err.message)}</p></section>`;
      return;
    }
    const order = { confirmed_idor: 0, potential_bac: 1, auth_walls: 2 };
    rows = (rows || []).slice().sort((a, b) =>
      (order[a.verdict] ?? 2) - (order[b.verdict] ?? 2) || a.host.localeCompare(b.host) || a.url.localeCompare(b.url));
    // Cached so the verdict chips re-paint instantly instead of re-running the whole scan
    // read; the rows are already in memory and nothing about them is mutable here.
    state.authDiffRows = rows;
    state.authDiffDomain = domain;
    state.authDiffSecondaryAuth = hasSecondary;
    paintAuthDiff(id);
  }

  // paintAuthDiff renders the replayed endpoints and wires the verdict chips. Each row
  // carries the same Copy cURL / Copy Raw HTTP / Replay ↗ actions as the Parameters tab
  // (handled by the shared document-level listeners), so a suspected BAC/IDOR endpoint can
  // be re-issued through the local proxy without retyping it.
  function paintAuthDiff(id) {
    const rows = state.authDiffRows || [];
    const domain = state.authDiffDomain || "";
    const filter = state.authDiffFilter || "all";
    const flagged = rows.filter((r) => r.verdict === "potential_bac").length;
    const confirmed = rows.filter((r) => r.verdict === "confirmed_idor").length;
    const walled = rows.filter((r) => r.verdict === "auth_walls").length;
    // The second identity is what makes this an IDOR test rather than a
    // broken-access-control test: with a secondary auth configured, two real
    // roles are compared against each other.
    const secondID = rows.find((r) => r.second_id)?.second_id || "unauthenticated";
    const twoRoles = secondID === "secondary_auth";
    const hasSecondary = state.authDiffSecondaryAuth === true;
    const shown = filter === "confirmed_idor" ? rows.filter((r) => r.verdict === "confirmed_idor")
      : filter === "potential_bac" ? rows.filter((r) => r.verdict === "potential_bac") : rows;
    app.innerHTML = `
      <section class="panel">
        <div class="actions" style="margin-bottom:0.75rem">
          <a class="btn secondary" href="#/scan/${esc(id)}">← Scan</a>
          ${rows.length ? `<a class="btn secondary" href="/api/scans/${esc(id)}/export?format=routes-verified">Export verified routes</a>` : ""}
        </div>
        <h2>Auth Differential Replay — ${esc(domain)}</h2>
        <div class="muted" style="margin-bottom:1rem;">
          ${rows.length ? `${rows.length} endpoint(s) replayed — ${confirmed} <strong>confirmed_idor</strong>, ${flagged} potential_bac, ${walled} behind a wall.${confirmed ? " Confirmed means a different identifier still returned a matching object; review those first." : (flagged ? " These say \"look here\", not \"confirmed\": only you can decide whether the second identity may see this data." : "")}
            <br>Compared: the scan's auth config against <strong>${twoRoles ? "the secondary (low-priv) identity" : "an unauthenticated client"}</strong>.${twoRoles ? " Two real roles answering identically is the IDOR case." : " Add a secondary identity to turn this into a role-versus-role IDOR test."}`
            : `No differential replay has run. Turn <strong>Auth diff: on</strong> on the URI page and start a crawl — verified routes are then replayed with the scan's auth config and ${twoRoles ? "the secondary identity" : "an unauthenticated client"}.`}
        </div>
        ${flagged > 0 && !hasSecondary ? `<p class="warn" style="border-left:3px solid var(--warn);padding:.4rem .7rem;background:var(--warn-soft);border-radius:var(--r-md)">Potential BAC rows were found but no second identity was supplied. The replay compared against an anonymous client — this finds missing auth checks, not one user reaching another's data. Supply a Secondary Auth credential to run the two-real-roles check.</p>` : ""}
        ${rows.length ? `
        <div class="filters" id="authdiff-filters">
          <button type="button" data-adf="all" class="${filter === "all" ? "active" : ""}">All <span class="badge count">${rows.length}</span></button>
          <button type="button" data-adf="confirmed_idor" class="${filter === "confirmed_idor" ? "active" : ""}">confirmed_idor <span class="badge count">${confirmed}</span></button>
          <button type="button" data-adf="potential_bac" class="${filter === "potential_bac" ? "active" : ""}">potential_bac <span class="badge count">${flagged}</span></button>
        </div>
        ${shown.length ? `<div style="overflow:auto">
        <table>
          <thead><tr><th>Verdict</th><th>Method</th><th>Endpoint</th><th class="hide-sm">Auth</th><th class="hide-sm">${twoRoles ? "Low-priv" : "Unauth"}</th><th class="hide-sm">Note</th><th></th></tr></thead>
          <tbody>
            ${shown.map((r) => {
              // Auth-diff rows carry method/url/host rather than the parameter shape the
              // copy/replay helpers expect; map once so both the cell and the actions agree.
              const req = { http_method: r.method, endpoint: r.url, host: r.host };
              return `
              <tr>
                <td><span class="badge ${r.verdict === "confirmed_idor" ? "sev-critical" : r.verdict === "potential_bac" ? "sev-high" : r.verdict === "auth_walls" ? "sev-low" : "sev-info"}">${esc(r.verdict || "—")}</span></td>
                <td>${esc(methodFor(req))}</td>
                <td class="url-col"><a class="url" href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a></td>
                <td class="hide-sm">${r.auth_status}</td>
                <td class="hide-sm">${r.unauth_status}</td>
                <td class="hide-sm muted">${esc(r.note || "")}</td>
                <td class="curl-col">${rowActions(id, req)}</td>
              </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>` : `<p class="muted">No endpoints with this verdict — switch back to “All”.</p>`}` : ""}
      </section>`;

    app.querySelectorAll("#authdiff-filters button").forEach((btn) => btn.addEventListener("click", () => {
      state.authDiffFilter = btn.getAttribute("data-adf");
      paintAuthDiff(id);
    }));
  }

  async function renderTLS(id) {
    state.filter = "all";
    closeES();
    app.innerHTML = `<section class="panel"><h2>TLS</h2><div class="muted">Loading…</div></section>`;
    try {
      const scan = await api(`/api/scans/${id}/tls`);
      app.innerHTML = `
        <section class="panel">
          <div class="actions" style="margin-bottom:0.75rem">
            <a class="btn secondary" href="#/scan/${esc(id)}">← Scan</a>
          </div>
          <h2>TLS Analysis — ${esc(scan.domain)}</h2>
          ${renderTLSContent(scan)}
        </section>`;
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>TLS</h2><p class="err">${esc(err.message)}</p></section>`;
    }
  }

  async function renderNuclei(id) {
    state.nucleiSeverity = "all";
    closeES();
    app.innerHTML = `<section class="panel"><h2>Nuclei</h2><div class="muted">Loading…</div></section>`;
    try {
      const scan = await api(`/api/scans/${id}/nuclei`);
      app.innerHTML = `
        <section class="panel">
          <div class="actions" style="margin-bottom:0.75rem">
            <a class="btn secondary" href="#/scan/${esc(id)}">← Scan</a>
          </div>
          <h2>Nuclei Findings — ${esc(scan.domain)}</h2>
          ${renderNucleiContent(scan)}
        </section>`;
      document.querySelector(".filters")?.addEventListener("click", (e) => {
        const btn = e.target.closest("button[data-sev]");
        if (!btn) return;
        state.nucleiSeverity = btn.getAttribute("data-sev");
        renderNuclei(id);
      });
    } catch (err) {
      app.innerHTML = `<section class="panel"><h2>Nuclei</h2><p class="err">${esc(err.message)}</p></section>`;
    }
  }

  // ---------- Command palette (Ctrl/Cmd+K) ----------
  let paletteDOM = null;
  let paletteItems = [];
  let paletteIndex = 0;
  let paletteScans = [];

  function ensurePalette() {
    if (paletteDOM) return paletteDOM;
    const overlay = document.createElement("div");
    overlay.className = "palette-overlay";
    overlay.hidden = true;
    overlay.innerHTML = `
      <div class="palette" role="dialog" aria-label="Command palette">
        <input id="palette-input" type="text" placeholder="Jump to a scan or action…" autocomplete="off" spellcheck="false" />
        <div class="palette-list" id="palette-list"></div>
        <div class="palette-foot"><span class="muted"><kbd>↑</kbd> <kbd>↓</kbd> navigate</span><span class="muted"><kbd>Enter</kbd> open</span><span class="muted"><kbd>Esc</kbd> close</span></div>
      </div>`;
    document.body.appendChild(overlay);
    paletteDOM = overlay;
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) closePalette();
      const item = e.target.closest(".palette-item");
      if (item) activatePaletteItem(parseInt(item.dataset.index, 10));
    });
    overlay.querySelector("#palette-input").addEventListener("input", renderPaletteList);
    overlay.querySelector("#palette-input").addEventListener("keydown", paletteKey);
    return overlay;
  }

  async function openPalette() {
    const overlay = ensurePalette();
    overlay.hidden = false;
    const input = overlay.querySelector("#palette-input");
    input.value = "";
    try {
      paletteScans = await api("/api/scans");
    } catch (_) {
      paletteScans = [];
    }
    renderPaletteList();
    input.focus();
  }

  function closePalette() {
    if (paletteDOM) paletteDOM.hidden = true;
  }

  function paletteActions() {
    return [
      { kind: "action", icon: "⌗", label: "Open tools", hint: "action", run: () => {
        closePalette();
        location.hash = "#/";
      } },
      { kind: "action", icon: "＋", label: "New scan", hint: "action", run: () => {
        closePalette();
        if (location.hash !== "#/scan") location.hash = "#/scan";
        setTimeout(() => document.querySelector("input[name=domain]")?.focus(), 60);
      } },
      { kind: "action", icon: "≡", label: "Open history", hint: "action", run: () => {
        closePalette();
        location.hash = "#/history";
      } },
    ];
  }

  function fuzzyMatch(query, text) {
    if (!query) return true;
    const q = query.toLowerCase();
    const t = text.toLowerCase();
    if (t.includes(q)) return true;
    let i = 0;
    for (const ch of t) {
      if (ch === q[i]) i++;
      if (i >= q.length) return true;
    }
    return false;
  }

  function renderPaletteList() {
    const overlay = ensurePalette();
    const input = overlay.querySelector("#palette-input");
    const list = overlay.querySelector("#palette-list");
    const q = input.value.trim();
    paletteItems = paletteActions();
    for (const s of paletteScans) {
      if (fuzzyMatch(q, s.domain)) {
        paletteItems.push({ kind: "scan", id: s.id, domain: s.domain, status: s.status, name_count: s.name_count, alive_count: s.alive_count });
      }
    }
    paletteIndex = 0;
    list.innerHTML = paletteItems.length ? paletteItems.map((it, i) => {
      if (it.kind === "action") {
        return `<button type="button" class="palette-item" data-index="${i}"><span class="pi-icon">${it.icon}</span><span>${it.label}</span><span class="pi-hint muted">${it.hint}</span></button>`;
      }
      const cls = isTerminal(it.status) ? "done" : "run";
      return `<button type="button" class="palette-item" data-index="${i}"><span class="pi-dot ${cls}"></span><span class="pi-domain">${esc(it.domain)}</span><span class="pi-hint muted">${esc(it.status)} · ${it.name_count ?? 0}n ${it.alive_count ?? 0}a</span></button>`;
    }).join("") : `<div class="muted" style="padding:0.6rem 0.8rem">No matches</div>`;
    paintPaletteActive();
  }

  function paintPaletteActive() {
    const overlay = ensurePalette();
    const items = overlay.querySelectorAll(".palette-item");
    items.forEach((el, i) => el.classList.toggle("active", i === paletteIndex));
    if (items[paletteIndex]) items[paletteIndex].scrollIntoView({ block: "nearest" });
  }

  function paletteKey(e) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (paletteItems.length) { paletteIndex = (paletteIndex + 1) % paletteItems.length; paintPaletteActive(); }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (paletteItems.length) { paletteIndex = (paletteIndex - 1 + paletteItems.length) % paletteItems.length; paintPaletteActive(); }
    } else if (e.key === "Enter") {
      e.preventDefault();
      activatePaletteItem(paletteIndex);
    } else if (e.key === "Escape") {
      closePalette();
    }
  }

  function activatePaletteItem(i) {
    const it = paletteItems[i];
    if (!it) return;
    if (it.kind === "action") { it.run(); return; }
    closePalette();
    location.hash = `#/scan/${it.id}`;
  }

  // ---- Chrome helpers: breadcrumb, active nav, back-to-top ----------------

  // The sticky header is static markup; keep its crumb and nav state in sync with the
  // hash route so the user always knows where they are (and where they can go back).
  // The nav is contextual: the scanner's own views only make sense inside the
  // scanner, and the platform home lists every tool.
  function updateChrome(parts) {
    const section = parts[0] || "";
    const inScan = section === "scan" || section === "history" || section === "agent";
    const crumb = document.querySelector(".crumb-current");
    if (crumb) {
      crumb.textContent = parts.length === 0 ? "Tools"
        : section === "history" ? "Run history"
        : section === "agent" ? "Agent activity"
        : section === "scan" ? `Scan${parts[2] ? ` · ${parts[2]}` : ""}`
        : section === "m" ? `Network VAPT · ${parts[1] === "netvapt" ? "VAPT Assistant" : "Module"}`
        : "Tools";
    }
    const moduleNav = document.getElementById("module-nav");
    const scanNav = document.getElementById("scan-nav");
    if (moduleNav) moduleNav.hidden = inScan;
    if (scanNav) scanNav.hidden = !inScan;
    // The switcher tracks the tool whose page is open: a netvapt route shows
    // Network Recon, every scanner route shows JS Scanner, the landing keeps the
    // default. Without this the switcher claims a tool the operator is not on,
    // and "switching" back to it reads as a no-op.
    syncToolSwitcher();
    if (!inScan) return;
    document.querySelectorAll("#scan-nav a").forEach((a) => {
      const href = a.getAttribute("href") || "";
      const active = (section === "history" && href === "#/history") ||
        (section === "agent" && href === "#/agent") ||
        (section === "scan" && href === "#/scan");
      if (active) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  // Styled confirm dialog — native confirm() is unstyled, blocks the event loop and
  // reads badly in dark mode. Same question, same Cancel/Delete affordance.
  function uiConfirm(title, detail = "") {
    return new Promise((resolve) => {
      const wrap = document.createElement("div");
      wrap.className = "modal-backdrop";
      wrap.innerHTML = `
        <div class="modal" role="alertdialog" aria-modal="true" aria-label="${esc(title)}">
          <h3>${esc(title)}</h3>
          ${detail ? `<p>${esc(detail)}</p>` : ""}
          <div class="actions" style="justify-content:flex-end">
            <button type="button" class="secondary" data-act="cancel">Cancel</button>
            <button type="button" class="danger" data-act="ok">Delete</button>
          </div>
        </div>`;
      document.body.appendChild(wrap);
      const done = (val) => { wrap.remove(); document.removeEventListener("keydown", onKey, true); resolve(val); };
      const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); done(false); } };
      document.addEventListener("keydown", onKey, true);
      wrap.addEventListener("click", (e) => { if (e.target === wrap) done(false); });
      wrap.querySelector('[data-act="cancel"]').addEventListener("click", () => done(false));
      wrap.querySelector('[data-act="ok"]').addEventListener("click", () => done(true));
      wrap.querySelector('[data-act="ok"]').focus();
    });
  }

  function fmtNum(n) {
    const v = Number(n);
    return Number.isFinite(v) ? v.toLocaleString("en-US") : String(n ?? "");
  }

  // Floating back-to-top: long host/URL tables mean a lot of scrolling.
  const backTop = document.createElement("button");
  backTop.className = "back-top";
  backTop.type = "button";
  backTop.setAttribute("aria-label", "Back to top");
  backTop.textContent = "↑";
  backTop.hidden = true;
  document.body.appendChild(backTop);
  window.addEventListener("scroll", () => { backTop.hidden = window.scrollY < 600; }, { passive: true });
  backTop.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));

  // ── the first render ─────────────────────────────────────────────────────
  //
  // Last, so every declaration above has run. A route can reach state that
  // is declared further down — the poll timers — and reading a `let` before
  // its declaration throws a temporal-dead-zone error that kills the whole
  // view. Opening the dashboard straight onto #/agent used to leave a blank
  // page for exactly that reason.
  route();
  // The registry feeds the header switcher and the picker; load it once, so a
  // deep link into the scanner still shows the right tool in the header.
  const toolSwitcher = document.getElementById("tool-switcher");
  if (toolSwitcher) {
    toolSwitcher.addEventListener("change", (e) => {
      const chosen = (state.modules || []).find((m) => m.id === e.target.value);
      if (chosen && chosen.home_href) location.hash = chosen.home_href;
    });
  }
  loadModules();
  // The Pi pill polls on every route, not just the Agent page: whether a
  // harness session is alive (and armed) is useful at a glance.
  refreshAgentPill();
  setInterval(refreshAgentPill, 15000);
  // The dashboard is embedded in the binary: a rebuilt server serves a new UI
  // while this tab keeps the old one, and the page then renders yesterday's
  // numbers as if they were live. The build stamp says so out loud.
  startBuildWatch();

})();
