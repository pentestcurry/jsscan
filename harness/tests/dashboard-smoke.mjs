/**
 * Dashboard smoke test — the pages must actually render.
 *
 * Run: node harness/tests/dashboard-smoke.mjs   (dashboard on 127.0.0.1:8080)
 *
 * The dashboard is a single-page app: a failure in one view leaves the
 * previous view on screen, so a half-broken dashboard looks like "the page
 * does not load" and nothing says why. The build-drift watch once threw a
 * temporal-dead-zone error at init — the launch page rendered, and every other
 * page then failed on constants that were never initialised, silently.
 *
 * This test evaluates the REAL served app.js in a minimal DOM and drives the
 * real router, so an init-time throw or a view that fails to render fails
 * here instead of in the browser.
 *
 * No dependencies: Node's vm runs the script, and a small shim stands in for
 * the DOM. Real HTTP is used for the API, so the payload shape is exercised
 * too.
 */

import vm from "node:vm";

const BASE = (process.env.JSSCAN_API ?? "http://127.0.0.1:8080").replace(/\/+$/, "");

let failures = 0;
function ok(msg) { console.log(`  ok — ${msg}`); }
function fail(msg) { failures++; console.error(`FAIL: ${msg}`); }

// ── a DOM small enough to be honest ────────────────────────────────────────
function makeElement(id = "") {
	const el = {
		id,
		innerHTML: "",
		textContent: "",
		value: "",
		title: "",
		href: "",
		disabled: false,
		checked: false,
		className: "",
		type: "",
		style: {},
		dataset: {},
		children: [],
		attributes: {},
		classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
		// Click handlers are recorded rather than dropped: the scan page wires its tab
		// switches through addEventListener, and the tabs are where the payload's own
		// shape is rendered. Dropping the handler would leave every tab unexercised —
		// which is how a crash on `key_usage.join` reached a user.
		_h: {},
		addEventListener(type, fn) { (el._h[type] ||= []).push(fn); },
		removeEventListener() {},
		appendChild(c) { this.children.push(c); return c; },
		remove() {},
		setAttribute() {},
		getAttribute() { return null; },
		removeAttribute() {},
		hasAttribute() { return false; },
		// A real page has the markup these queries look for, so a query resolves
		// to an element rather than to null. Returning null here would make the
		// smoke test fail on code that is correct in a browser.
		querySelector(sel) {
			el._q ||= {};
			if (!el._q[sel]) el._q[sel] = makeElement(`${id}${sel}`);
			return el._q[sel];
		},
		querySelectorAll() { return []; },
		closest() { return null; },
		focus() {},
		click() {},
		contains() { return false; },
		insertAdjacentHTML() {},
		scrollIntoView() {},
		getBoundingClientRect() { return { top: 0, left: 0, width: 0, height: 0 }; },
	};
	return el;
}

const elements = new Map();
const docHandlers = {};
const winHandlers = {};

const document = {
	documentElement: makeElement("html"),
	body: makeElement("body"),
	head: makeElement("head"),
	title: "",
	getElementById(id) {
		if (!elements.has(id)) elements.set(id, makeElement(id));
		return elements.get(id);
	},
	querySelector(sel) {
		if (sel.includes("jsscan-build")) return { content: "smoke-build" };
		return null;
	},
	querySelectorAll() { return []; },
	createElement(tag) { return makeElement(tag); },
	addEventListener(type, fn) { (docHandlers[type] ||= []).push(fn); },
	removeEventListener() {},
	execCommand() { return true; },
};

const location = { hash: "", href: `${BASE}/`, reload() {} };
const window = {
	document,
	location,
	addEventListener(type, fn) { (winHandlers[type] ||= []).push(fn); },
	removeEventListener() {},
	setTimeout: (fn, ms) => setTimeout(fn, ms),
	clearTimeout: (id) => clearTimeout(id),
	setInterval: () => 0,
	clearInterval() {},
	matchMedia: () => ({ matches: false, addEventListener() {} }),
	getComputedStyle: () => ({}),
	scrollTo() {},
	requestAnimationFrame: (fn) => setTimeout(fn, 0),
};
window.window = window;

const store = new Map();
const localStorage = {
	getItem: (k) => (store.has(k) ? store.get(k) : null),
	setItem: (k, v) => store.set(k, String(v)),
	removeItem: (k) => store.delete(k),
};

const context = {
	console,
	Promise, Date, Math, JSON, URL, URLSearchParams, FormData, Blob,
	setTimeout, clearTimeout,
	setInterval: () => 0,
	clearInterval() {},
	document, window, location, localStorage,
	navigator: { clipboard: { writeText: async () => {} }, userAgent: "smoke" },
	EventSource: class { constructor() {} addEventListener() {} close() {} },
	getComputedStyle: () => ({}),
	matchMedia: () => ({ matches: false, addEventListener() {} }),
	fetch: (path, opts) =>
		fetch(typeof path === "string" && path.startsWith("/") ? BASE + path : path, opts),
};
context.globalThis = context;
context.self = context;
vm.createContext(context);

// Any promise that rejects without a handler is a broken view: fail loudly.
const rejections = [];
process.on("unhandledRejection", (reason) => rejections.push(reason));

console.log(`dashboard smoke — ${BASE}\n`);

// Boot on a deep link, the way a bookmarked one does.
//
// The first render used to run at the top of the script, before the poll
// timers were declared — so opening the dashboard on #/agent read a `let`
// before its declaration and threw a temporal-dead-zone error that left a
// blank page. The router below cannot see that: it navigates after the
// script has run. Evaluating the script with the hash already set is what a
// bookmarked link does, and it is the only way to reach that path.
location.hash = "#/agent";

let src;
try {
	const res = await fetch(`${BASE}/assets/app.js`);
	if (!res.ok) throw new Error(`app.js HTTP ${res.status}`);
	src = await res.text();
} catch (e) {
	fail(`cannot fetch the dashboard's app.js: ${e.message}`);
	process.exit(1);
}

try {
	vm.runInContext(src, context, { filename: "app.js" });
	ok("app.js evaluated without throwing");
} catch (e) {
	fail(`app.js threw at init: ${e?.stack || e}`);
	process.exit(1);
}

await new Promise((r) => setTimeout(r, 500));

const appEl = elements.get("app");
const navHandlers = winHandlers["hashchange"] || [];
if (!navHandlers.length) {
	fail("the app registered no hashchange handler — the router is not wired");
} else {
	ok("the router is wired");
}

async function route(hash, marker, label) {
	location.hash = hash;
	try {
		for (const handler of navHandlers) await handler();
	} catch (e) {
		fail(`${label} threw: ${e?.message || e}`);
		return;
	}
	const html = appEl?.innerHTML || "";
	if (!html || html.length < 200) {
		fail(`${label} rendered nothing (${html.length} chars)`);
		return;
	}
	if (marker && !html.includes(marker)) {
		fail(`${label} did not render "${marker}" (${html.length} chars)`);
		return;
	}
	ok(`${label} rendered (${html.length} chars)`);
}

await route("#/", "start-form", "launch page");
await route("#/history", "select-all-scans", "run history");
await route("#/agent", "agent", "agent page");

// The scan page needs a real scan id.
let scanID = "";
try {
	const list = await (await fetch(`${BASE}/api/scans`)).json();
	scanID = list?.[0]?.id || "";
} catch { /* the route check below will report it */ }
if (scanID) {
	await route(`#/scan/${scanID}`, "scan-tabs", "scan page");

	// Every tab, not just the default one. The scan page renders each tab's data from the
	// payload, so a tab nobody drives is a payload shape nobody checks: the TLS tab died on
	// a certificate whose `key_usage` was null, and the smoke test never opened it.
	// The handlers array is live: every paint attaches another one, so iterating it would
	// never terminate. The last handler is the current paint's, and it is equivalent to the
	// rest, so one call per tab is enough.
	const tabHandlers = document.getElementById("scan-tabs")._h?.click || [];
	const tabHandler = tabHandlers[tabHandlers.length - 1];
	// Only the tabs that paint straight from the scan payload. Since §3.66 the
	// params and secrets tabs fetch their rows over HTTP and paint a loading
	// line first — driving them checks that loading path, which is the one a
	// payload-shape mistake can crash. The evidence and authorization tabs load
	// whole panels over HTTP, so driving them here would leave a pending fetch
	// and hold the process open; their own endpoints are checked separately.
	for (const tab of ["tls", "nuclei", "params", "secrets"]) {
		if (!tabHandler) { fail("the scan page wired no tab handler"); break; }
		const ev = {
			target: {
				closest: (sel) => (sel === "button[data-tab]" ? { getAttribute: () => tab } : null),
			},
		};
		try {
			// Drive the handler, but do not await it: a tab whose panel fills asynchronously
			// would otherwise hold the process open on a slow read. The paint that crashed was
			// synchronous — every tab renders its data from the scan payload — so checking
			// innerHTML straight after the call is what exercises the shape.
			const r = tabHandler(ev);
			if (r && typeof r.then === "function") r.catch(() => {});
		} catch (e) {
			fail(`scan tab "${tab}" threw: ${e?.message || e}`);
			continue;
		}
		const html = appEl?.innerHTML || "";
		if (process.env.JSSCAN_SMOKE_DEBUG) console.log(`[debug] tab "${tab}": ${html.length} chars :: ${html.slice(0, 160).replace(/\n/g, " ")} :: loading=${html.includes("Loading ")}`);
		if (!html || html.length < 200) fail(`scan tab "${tab}" rendered nothing (${html.length} chars)`);
		else if (html.includes("Cannot read properties of null")) fail(`scan tab "${tab}" rendered an error panel`);
		else ok(`scan tab "${tab}" rendered (${html.length} chars)`);
	}

	// The Secrets tab's severity chips must narrow the table. The default view is
	// grouped by value, and it used to render every distinct value regardless of
	// the selected severity — so "critical / high / medium / low" all showed the
	// same rows and the chips looked inert. The secrets rows load asynchronously
	// (the tab paints a loading line first), so wait for that paint.
	await new Promise((r) => setTimeout(r, 2000));
	const secretsHTML = appEl?.innerHTML || "";
	const sevChips = secretsHTML.match(/data-ssev="(critical|high|medium|low|info)"/g) || [];
	if (sevChips.length >= 2) {
		const rowCount = () => (appEl.innerHTML.match(/<tr>/g) || []).length;
		const before = rowCount();
		const severity = sevChips[0].match(/data-ssev="([a-z]+)"/)[1];
		// Snapshot the handlers: the array is live and every paint appends another,
		// so iterating it directly would never terminate (same trap as the tabs).
		const chipHandlers = [...(document.getElementById("tab-content")._h?.click || [])];
		const ev = {
			target: { closest: (sel) => (sel === "button[data-ssev]" ? { getAttribute: () => severity } : null) },
		};
		for (const h of chipHandlers) {
			try {
				const r = h(ev);
				if (r && typeof r.then === "function") r.catch(() => {});
			} catch (e) {
				fail(`secrets severity chip "${severity}" threw: ${e?.message || e}`);
				break;
			}
		}
		const after = rowCount();
		if (before > 1 && after >= before) {
			fail(`secrets severity chip "${severity}" did not filter the table (${before} → ${after} rows)`);
		} else {
			ok(`secrets severity chip "${severity}" filters the table (${before} → ${after} rows)`);
		}
	} else {
		ok("no secrets severity chips to drive (fewer than 2 severity buckets)");
	}
} else {
	fail("no scan to render — the estate is empty");
}

await new Promise((r) => setTimeout(r, 500));
if (rejections.length) {
	for (const r of rejections) fail(`unhandled rejection: ${r?.message || r}`);
} else {
	ok("no unhandled promise rejections");
}

if (failures) {
	console.error(`\n${failures} check(s) failed`);
	process.exit(1);
}
console.log("\nALL DASHBOARD CHECKS PASSED");
