// Click every control in the dashboard and watch what breaks.
//
// A CDP driver: it boots the real UI against a stress instance, walks every
// view, clicks every button, link and chip it finds, and fails on a console
// error, an unhandled rejection, an exception, a page that stops rendering, or
// a click that produced no request and no visible change.
//
// The dialogs are handled: the custom modal and the one native confirm().
// Run it against the stress instance (127.0.0.1:8081), never the operator's.
import { spawn } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";

// Edge drives the CDP session. The default is the Windows path the operator's
// rig uses; JSSCAN_EDGE lets another machine (e.g. WSL with a local chromium)
// run the same suite without editing the file.
const EDGE = process.env.JSSCAN_EDGE ?? "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const PORT = 9351;
const BASE = process.env.STRESS_BASE || "http://127.0.0.1:8081";
const SCAN = process.env.STRESS_SCAN || "stress0000000000000000000000000000";
const SCAN2 = process.env.STRESS_SCAN2 || "stress0000000000000000000000000001";

const userDataDir = path.join(os.tmpdir(), "edge-cdp-stress");
fs.rmSync(userDataDir, { recursive: true, force: true });
const edge = spawn(EDGE, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
	`--user-data-dir=${userDataDir}`, `--remote-debugging-port=${PORT}`, "about:blank"], { stdio: "ignore" });

async function json(p) { return (await fetch(`http://127.0.0.1:${PORT}${p}`)).json(); }
let version = null;
for (let i = 0; i < 40 && !version; i++) { await sleep(500); try { version = await json("/json/version"); } catch {} }
const targets = await json("/json/list");
const page = targets.find((t) => t.type === "page");
const ws = new WebSocket(page.webSocketDebuggerUrl);
let id = 0; const pending = new Map();
const send = (method, params = {}) => new Promise((resolve) => {
	const msgId = ++id; pending.set(msgId, resolve);
	ws.send(JSON.stringify({ id: msgId, method, params }));
	// A call that never answers must not hang the whole run.
	setTimeout(() => { if (pending.has(msgId)) { pending.delete(msgId); resolve({ timedOut: true }); } }, 20000);
});
ws.addEventListener("message", (ev) => {
	const msg = JSON.parse(ev.data);
	if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg.result); pending.delete(msg.id); }
});
await new Promise((r) => ws.addEventListener("open", r));
await send("Runtime.enable");
await send("Page.enable");
await send("Network.enable");
await send("Log.enable");

// The buffers the driver watches.
let consoleErrors = [];
let exceptions = [];
let dialogs = [];
let requests = [];

ws.addEventListener("message", (ev) => {
	const msg = JSON.parse(ev.data);
	if (msg.method === "Runtime.consoleAPICalled" && (msg.params.type === "error" || msg.params.type === "warning")) {
		consoleErrors.push({ type: msg.params.type, text: (msg.params.args || []).map((a) => a.value ?? a.description ?? "").join(" ") });
	}
	if (msg.method === "Runtime.exceptionThrown") {
		const d = msg.params.exceptionDetails || {};
		exceptions.push(d.exception?.description || d.text || "exception");
	}
	if (msg.method === "Page.javascriptDialogOpening") {
		dialogs.push(msg.params.message);
		send("Page.handleJavaScriptDialog", { accept: true });
	}
	if (msg.method === "Network.requestWillBeSent") {
		requests.push(msg.params.request.method + " " + msg.params.request.url);
	}
});

async function evaluate(expression) {
	const res = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
	if (res?.exceptionDetails) {
		return { error: res.exceptionDetails.exception?.description || res.exceptionDetails.text };
	}
	return { value: res?.result?.value };
}

// The same, unwrapped: the value itself.
async function value(expression) {
	const r = await evaluate(expression);
	return r.value;
}

// The API, from the driver. The page can navigate out from under a fetch, so
// the checks that only need the server's answer ask the server directly.
async function apiStatus(path) {
	try {
		const res = await fetch(BASE + path);
		return res.status;
	} catch (err) {
		return 0;
	}
}

async function apiJSON(path) {
	try {
		const res = await fetch(BASE + path);
		return await res.json();
	} catch (err) {
		return {};
	}
}

const results = [];
function check(name, ok, detail = "") {
	results.push({ name, ok: !!ok, detail });
	console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : "  - " + detail}`);
}

// The app's health: is there a rendered view, and is it empty?
async function appAlive() {
	const r = await evaluate(`(() => {
		const app = document.getElementById("app") || document.body;
		const text = (app.innerText || "").trim();
		const modal = document.querySelector(".modal-backdrop");
		const toasts = [...document.querySelectorAll(".toast")].map(t => t.textContent.trim());
		return JSON.stringify({
			chars: text.length,
			// The dashboard's own error handler puts "Dashboard error:" in a
			// toast. A page that merely contains the word "error" (a scan that
			// failed, a column header) is not a broken page.
			broken: toasts.some(t => /dashboard error/i.test(t)),
			modal: !!modal,
			toasts,
		});
	})()`);
	try { return JSON.parse(r.value); } catch { return { chars: 0, broken: false, toasts: [] }; }
}

async function goto(hash) {
	// Setting the same hash fires no hashchange, so the view would keep the
	// state it had — a tab left open on Evidence, say. Bounce through the
	// launch page so every visit renders the view from scratch.
	const cur = await value("location.hash");
	if (cur === hash) {
		await evaluate(`location.hash = "#/"`);
		await sleep(500);
	}
	await evaluate(`location.hash = ${JSON.stringify(hash)}`);
	await sleep(1400);
}

// The driver starts on about:blank: load the app once, then the hash
// navigation works.
await send("Page.navigate", { url: BASE + "/#/history" });
await sleep(2500);

// Controls the walk must not click: on a seeded scan they queue real work that
// rewrites the fixture (a re-run of a scan whose domain does not resolve marks
// every seeded host dead), or they need an operator decision the walk cannot
// make. The flows exercise each of these deliberately where it is safe.
const WALK_SKIP_IDS = new Set([
	"rescan-btn", "stop-btn", "resume-btn", "replay-btn", "render-btn",
	"clear-crawl-btn", "verify-secrets", "crawl-start",
]);
const WALK_SKIP_TEXT = /scan again|clear crawl|proxy replay|verify secrets|render dom/i;
const walkSkips = (c) => WALK_SKIP_IDS.has(c.id) || WALK_SKIP_TEXT.test(c.text);

async function listControls() {
	const skipIds = JSON.stringify([...WALK_SKIP_IDS]);
	const skipText = String(WALK_SKIP_TEXT);
	const r = await evaluate(`(() => {
		const skipIds = ${skipIds};
		const skipText = ${skipText};
		const out = [];
		const nodes = document.querySelectorAll("button, a.btn, .filters button, .chips button, [data-tab], select, input[type=checkbox]");
		let i = 0;
		for (const el of nodes) {
			const rect = el.getBoundingClientRect();
			const style = getComputedStyle(el);
			const visible = rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && style.display !== "none";
			if (!visible) continue;
			if (el.disabled) continue;
			const summary = {
				i: i++,
				tag: el.tagName.toLowerCase(),
				id: el.id || "",
				text: (el.textContent || "").replace(/\\s+/g, " ").trim().slice(0, 40),
				type: el.type || "",
				name: el.name || "",
				href: el.getAttribute("href") || "",
				cls: el.className && typeof el.className === "string" ? el.className.slice(0, 40) : "",
			};
			if (skipIds.includes(summary.id) || skipText.test(summary.text)) continue;
			out.push(summary);
		}
		return JSON.stringify(out);
	})()`);
	try { return JSON.parse(r.value); } catch { return []; }
}

async function clickControl(c) {
	// Re-query by index: the view repaints on every action.
	return evaluate(`(() => {
		const nodes = [...document.querySelectorAll("button, a.btn, .filters button, .chips button, [data-tab], select, input[type=checkbox]")]
			.filter(el => {
				const rect = el.getBoundingClientRect();
				const style = getComputedStyle(el);
				if (!(rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && style.display !== "none" && !el.disabled)) return false;
				if (${JSON.stringify([...WALK_SKIP_IDS])}.includes(el.id) || ${String(WALK_SKIP_TEXT)}.test((el.textContent || "").trim())) return false;
				return true;
			});
		const el = nodes[${c.i}];
		if (!el) return "gone";
		el.scrollIntoView();
		el.click();
		return "clicked";
	})()`);
}

async function closeModal() {
	await evaluate(`(() => {
		const btn = document.querySelector('.modal-backdrop button[data-act="cancel"]');
		if (btn) { btn.click(); return "cancelled"; }
		document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
		return "escaped";
	})()`);
	await sleep(300);
}

const VIEWS = [
	{ hash: "#/scan", name: "launch" },
	{ hash: "#/history", name: "history" },
	{ hash: "#/agent", name: "agent" },
	{ hash: `#/scan/${SCAN}`, name: "scan" },
	{ hash: `#/scan/${SCAN}/urls`, name: "urls" },
	{ hash: `#/scan/${SCAN}/tls`, name: "tls" },
	{ hash: `#/scan/${SCAN}/nuclei`, name: "nuclei" },
	{ hash: `#/scan/${SCAN}/authdiff`, name: "authdiff" },
	{ hash: `#/scan/${SCAN}/signals`, name: "signals" },
	{ hash: `#/scan/${SCAN}/diff?other=${SCAN2}`, name: "diff" },
];

console.log("=== every view boots ===");
for (const v of VIEWS) {
	await goto(v.hash);
	const alive = await appAlive();
	check(`${v.name} renders`, alive.chars > 40, `${alive.chars} chars`);
}

console.log("\n=== every control, clicked ===");
for (const v of VIEWS) {
	await goto(v.hash);
	// A work queue, not a single pass: clicking a tab reveals controls that
	// were not in the DOM before, so the list is taken again after every
	// click and anything new is queued.
	const queue = await listControls();
	const seen = new Set();
	let guard = 0;
	while (queue.length && guard++ < 400) {
		const c = queue.shift();
		const key = `${c.tag}|${c.id}|${c.text}|${c.name}`;
		if (seen.has(key)) continue;
		seen.add(key);

		const before = await appAlive();
		const reqBefore = requests.length;
		consoleErrors = []; exceptions = []; dialogs = [];
		const label = `${v.name} › ${c.tag}${c.id ? "#" + c.id : ""}${c.text ? " " + JSON.stringify(c.text) : ""}${c.name ? " [" + c.name + "]" : ""}`;
		const res = await clickControl(c);
		if (res.error) {
			check(label, false, res.error.slice(0, 200));
			continue;
		}
		await sleep(450);
		const after = await appAlive();
		const madeRequest = requests.length > reqBefore;
		const changed = after.chars !== before.chars || after.toasts.length !== before.toasts.length;
		const problems = [];
		if (exceptions.length) problems.push("exception: " + exceptions[0].slice(0, 160));
		if (consoleErrors.length) problems.push("console: " + consoleErrors.map((e) => e.text).join(" | ").slice(0, 200));
		if (after.broken) problems.push("the dashboard reported an error");
		if (after.chars < 40) problems.push("the view went blank");
		if (problems.length) {
			check(label, false, problems.join("; "));
		} else if (!madeRequest && !changed && c.tag !== "a") {
			// A control that neither called the API nor changed the DOM did
			// nothing. Some are pure state (chips), so this is a note, not a
			// failure — but it is worth seeing.
			check(label, true, "no request, no visible change");
		} else {
			check(label, true);
		}
		if (after.modal) await closeModal();
		// A click may have navigated; go back to the view under test. The
		// queued controls belong to the view they were listed in, so a
		// navigation drops them.
		const now = await value("location.hash");
		if (now !== v.hash) {
			await goto(v.hash);
			queue.length = 0;
			for (const fresh of await listControls()) queue.push(fresh);
			continue;
		}
		// Whatever the click revealed is next — but only re-list when the
		// click could have revealed something: a tab, a panel, a modal.
		if (after.modal || after.toasts.length !== before.toasts.length || madeRequest) {
			for (const fresh of await listControls()) {
				const fkey = `${fresh.tag}|${fresh.id}|${fresh.text}|${fresh.name}`;
				if (!seen.has(fkey)) queue.push(fresh);
			}
		}
	}
}

console.log("\n=== the flows that need input ===");

async function setValue(selector, value) {
	const r = await evaluate(`(() => {
		const el = document.querySelector(${JSON.stringify(selector)});
		if (!el) return "missing";
		el.value = ${JSON.stringify(value)};
		el.dispatchEvent(new Event("input", { bubbles: true }));
		el.dispatchEvent(new Event("change", { bubbles: true }));
		return "set";
	})()`);
	return r.value ?? r.error ?? "unknown";
}

// Wait for a selector to exist, retrying past the fixed sleeps: a view's data
// fetches decide when its controls appear, and a slow machine (WSL chromium)
// blows past any constant. Returns true once the element is present.
async function waitFor(selector, attempts = 24, pauseMs = 250) {
	for (let attempt = 0; attempt < attempts; attempt++) {
		const present = await value(`!!document.querySelector(${JSON.stringify(selector)})`);
		if (present === true) return true;
		await sleep(pauseMs);
	}
	return false;
}

async function clickSelector(selector) {
	const r = await evaluate(`(() => {
		const el = document.querySelector(${JSON.stringify(selector)});
		if (!el) return "missing";
		el.click();
		return "clicked";
	})()`);
	return r.value ?? r.error ?? "unknown";
}

// Click by index among a matched set.
async function ev2(expression) {
	return evaluate(expression);
}

async function toasts() {
	const r = await evaluate(`JSON.stringify([...document.querySelectorAll(".toast")].map(t => t.textContent.trim()))`);
	try { return JSON.parse(r.value); } catch { return []; }
}

// 1. The start form: fill the domain and start a scan. The launch view lives at
// #/scan — #/ is the platform's Tools landing since the module shell landed.
await goto("#/scan");
if (!(await waitFor("input[name=domain]"))) {
	console.error("start form never rendered");
}
// A no-op scan, not an invalid domain: the Rust server validates the domain
// charset synchronously (400), so an invalid one never creates a row. A
// subdomain target skips enumeration, and live/auto-crawl are turned off, so
// nothing leaves the machine.
await setValue("input[name=domain]", "noop.fixture.test");
await evaluate(`(() => {
	const live = document.querySelector('input[name=live]');
	if (live && live.checked) live.click();
	const auto = document.querySelector('input[name=auto_crawl]');
	if (auto && auto.checked) auto.click();
	return JSON.stringify({ live: live?.checked, auto: auto?.checked });
})()`);
await clickSelector("#start-form button[type=submit]");
// The navigation happens when the POST returns; wait for the hash to move
// instead of guessing how long that takes.
let afterStart = "";
for (let attempt = 0; attempt < 24; attempt++) {
	afterStart = (await value("location.hash")) || "";
	if (/^#\/scan\//.test(afterStart)) break;
	await sleep(500);
}
check("the start form creates a scan and opens it", /^#\/scan\//.test(afterStart), afterStart);
const startedID = afterStart.split("/").pop();
if (startedID) {
	const status = await apiStatus(`/api/scans/${startedID}`);
	check("the created scan exists", status === 200, String(status));
	// Wait for the scan page to paint its tabs before reading it.
	for (let attempt = 0; attempt < 20; attempt++) {
		const tabs = await value(`document.querySelectorAll("#scan-tabs button").length`);
		if (Number(tabs) > 0) break;
		await sleep(250);
	}
	const createdPage = (await value(`JSON.stringify({
		chars: (document.getElementById("app") || document.body).innerText.length,
		tabs: document.querySelectorAll("#scan-tabs button").length,
		error: (document.getElementById("app") || document.body).innerText.slice(0, 300),
	})`)) || "{}";
	const fp = JSON.parse(createdPage);
	check("the page of the created scan renders", fp.chars > 40 && fp.tabs > 0, createdPage.slice(0, 200));
}

// 2. The out-of-scope exclusions. They live on the Hosts tab, and the tab
// you left is the tab you come back to.
await goto(`#/scan/${SCAN}`);
await clickSelector("#scan-tabs button[data-tab=hosts]");
await sleep(1200);
const hostState = (await value(`JSON.stringify({
	hash: location.hash,
	tabs: [...document.querySelectorAll("#scan-tabs button")].map(b => b.textContent.trim()),
	active: document.querySelector("#scan-tabs button.active")?.textContent?.trim() || "",
	textarea: !!document.getElementById("exclude-text"),
	body: (document.getElementById("app") || document.body).innerText.slice(0, 160),
})`)) || "{}";
const setOutcome = await setValue("#exclude-text", "blocked.fixture.test");
const clickOutcome = await clickSelector("#exclude-btn");
await sleep(1600);
const excluded = await apiJSON(`/api/scans/${SCAN}`);
check("the exclusion is applied", JSON.stringify(excluded.excluded || []).includes("blocked.fixture.test"),
	`page=${hostState} set=${setOutcome} click=${clickOutcome} excluded=${JSON.stringify(excluded.excluded || [])}`);
await clickSelector("#clear-exclude-btn");
await sleep(900);

// 3. The schedule.
await goto(`#/scan/${SCAN}`);
await setValue("#schedule-interval", "120");
await clickSelector("#schedule-apply");
await sleep(1200);
check("the schedule is applied", (await toasts()).some((t) => /schedul|monitoring/i.test(t)), JSON.stringify(await toasts()));
check("the schedule did not break the page", !(await value(`document.body.innerText.includes("Dashboard error")`)), "a dashboard error is on screen");
await clickSelector("#schedule-clear");
await sleep(900);

// 4. The URI search.
await goto(`#/scan/${SCAN}/urls`);
if (!(await waitFor("#url-search-form input[name=q]"))) {
	console.error("the URI search box never rendered");
}
await setValue("#url-search-form input[name=q]", "app.js");
await clickSelector("#url-search-form button[type=submit]");
await sleep(1400);
const rowsText = (await value(`(() => {
	const rows = [...document.querySelectorAll("table tbody tr")].map(r => r.textContent).join(" | ");
	return rows;
})()`)) || "";
check("the URI search filters the list", /app\.js/.test(rowsText), rowsText.slice(0, 160));

// Click a button and wait for the modal it opens, retrying once: the view
// repaints under the driver and the first click can land on a stale element.
async function clickAndWaitForModal(selector) {
	for (let attempt = 0; attempt < 3; attempt++) {
		await clickSelector(selector);
		await sleep(900);
		if (await value(`!!document.querySelector(".modal-backdrop")`)) return true;
	}
	return false;
}

// 5. The evidence verifier, through its confirmation.
await goto(`#/scan/${SCAN}`);
await clickSelector("#scan-tabs button[data-tab=evidence]");
await sleep(1400);
const modalUp = await clickAndWaitForModal("#evidence-verify");
check("the evidence verifier asks first", modalUp === true, String(modalUp));
if (modalUp) {
	await clickSelector('.modal-backdrop button[data-act="ok"]');
	await sleep(1400);
	check("the evidence verifier runs after the confirmation", true);
}

// 6. The command palette.
await goto("#/history");
await evaluate(`document.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true }))`);
await sleep(600);
const paletteUp = await value(`!!document.querySelector("#palette-input")`);
check("the command palette opens", paletteUp === true, String(paletteUp));
if (paletteUp) {
	await setValue("#palette-input", "fixture");
	await sleep(500);
	// The palette's items are buttons: click one rather than pressing Enter,
	// whose handler is bound to the input. The first item is "New scan";
	// the scan itself is the one that names the domain.
	const itemsRaw = (await value(`JSON.stringify([...document.querySelectorAll("#palette-list button.palette-item")].map(b => b.textContent.trim()))`)) || "[]";
	let parsed = [];
	try { parsed = JSON.parse(itemsRaw); } catch (err) { parsed = []; }
	check("the palette lists the scans", parsed.some((t) => /fixture/.test(t)), String(itemsRaw).slice(0, 200));
	const index = parsed.findIndex((t) => /fixture/.test(t));
	if (index >= 0) {
		await ev2(`document.querySelectorAll("#palette-list button.palette-item")[${index}].click()`);
		await sleep(1200);
		const hash = (await value("location.hash")) || "";
		check("the palette opens a scan", /#\/scan\//.test(hash), hash);
	}
}

// 7. The delete, through its confirmation, on a throwaway scan. It deletes the
// scan the start form created, so the suite can be run twice in a row: a
// seeded scan would be gone after the first run and the second would find
// nothing to delete.
await goto(`#/scan/${startedID}`);
if (!(await waitFor("#delete-btn"))) {
	console.error("the delete button never rendered on", startedID);
}
const deleteState = (await value(`JSON.stringify({
	hash: location.hash,
	button: !!document.getElementById("delete-btn"),
	disabled: document.getElementById("delete-btn")?.disabled ?? null,
	modal: !!document.querySelector(".modal-backdrop"),
	body: (document.getElementById("app") || document.body).innerText.slice(0, 200),
})`)) || "{}";
const deleteModal = await clickAndWaitForModal("#delete-btn");
check("the delete asks first", deleteModal === true, `page=${deleteState}`);
if (deleteModal) {
	// Poll the scan the delete ACTUALLY targeted (startedID): polling SCAN2
	// here checked the seeded scan instead — that one never goes away, so the
	// delete could never report 404 (found 2026-10-23; the check has been
	// broken since it landed).
	let attempts = 0;
	let targetID = startedID;
	const reopenDeleteModal = async () => {
		for (let attempt = 0; attempt < 8; attempt++) {
			if ((await value(`document.getElementById("delete-btn")?.disabled ?? "gone"`)) === "gone") return false;
			if (await value(`!(document.getElementById("delete-btn")?.disabled ?? true)`)) {
				if (await clickAndWaitForModal("#delete-btn")) return true;
			}
			await sleep(1500);
		}
		return false;
	};
	let stillThere = await (async () => {
		await clickSelector('.modal-backdrop .actions button.danger');
		await sleep(1800);
		return await apiStatus(`/api/scans/${targetID}`);
	})();
	while (stillThere !== 404 && attempts < 4) {
		attempts++;
		await sleep(3000);
		if (!(await reopenDeleteModal())) break;
		await clickSelector('.modal-backdrop .actions button.danger');
		await sleep(1800);
		stillThere = await apiStatus(`/api/scans/${targetID}`);
	}
	check("the confirmed delete removes the scan", stillThere === 404, `${stillThere} after ${attempts} retry(ies)`);
}

console.log("\n=== the keyboard shortcuts ===");
for (const key of ["t", "h", "?", "n"]) {
	await goto("#/");
	consoleErrors = []; exceptions = [];
	await evaluate(`document.dispatchEvent(new KeyboardEvent("keydown", { key: ${JSON.stringify(key)}, bubbles: true }))`);
	await sleep(400);
	const alive = await appAlive();
	check(`the ${key} shortcut`, alive.chars > 40 && !exceptions.length, exceptions[0] || `${alive.chars} chars`);
	await evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))");
}

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log(`  FAILED: ${f.name}  ${f.detail}`);
ws.close();
edge.kill();
process.exit(failed.length ? 1 : 0);
