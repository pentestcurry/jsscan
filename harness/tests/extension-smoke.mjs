/**
 * Runtime smoke test for the JS Scanner Pi extension (M1 + M2 + VDP tool).
 *
 * Loads the real extension TypeScript through Pi's own bundled jiti
 * (versioned under ~/.pi/agent/install/releases), fakes only the
 * ExtensionAPI surface, and drives:
 *
 *   1. the permission gate — fail-closed states (no policy, changed policy),
 *   2. the /jsscan-policy command — load + reset to allowed,
 *   3. M2 scope enforcement — per-scan tools resolve the scan's domain from
 *      the local estate index and check it against the loaded policy before
 *      the tool runs; out-of-scope ids, unknown ids and an unreadable index
 *      all fail closed, and scans_list hides out-of-scope rows. jsscan_vdp
 *      takes a domain directly and is checked the same way,
 *   3b. the gated scan start (jsscan_scan_start) — every refusal path: the
 *      policy flag, the operator-armed window, the domain scope, the
 *      policy_url scheme and the bad-flag-type load. The happy path is
 *      operator-tested only; this smoke never POSTs a scan.
 *   4. all eight read-only tools end-to-end against the live dashboard REST API.
 *   5. the Agent-view telemetry hooks — every session/tool event has a
 *      handler; reporting is disabled for the smoke (JSSCAN_AGENT_LOG=0) so
 *      dry runs never populate the operator's live log.
 *
 * Run: node harness/tests/extension-smoke.mjs   (server on JSSCAN_API, default 127.0.0.1:8080)
 * Exit 0 = everything passed. No model needed — this never invokes an agent.
 */

import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { createRequire } from "node:module";

const REPO = new URL("../..", import.meta.url).pathname;
const EXT_PATH = path.join(REPO, ".pi/extensions/jsscan/index.ts");
const POLICY_EXAMPLE = path.join(REPO, "harness/policy/jsscan.policy.example.md");
const TEST_POLICY_TEMP = "/tmp/opencode/jsscan-smoke-policy.md";
const API_BASE = (process.env.JSSCAN_API ?? "http://127.0.0.1:8080").replace(/\/+$/, "");

function fail(msg) {
	console.error(`FAIL: ${msg}`);
	process.exit(1);
}
function ok(msg) {
	console.log(`  ok — ${msg}`);
}

/** smoke policy factory — valid per parsePolicy's requirements. allowScanStart
 *  is omitted when undefined (the backwards-compatible shape: absent = false). */
function writePolicy(scopeIn, scopeOut = [], note = "", allowScanStart) {
	const flag = allowScanStart === undefined ? "" : `,\n  "allow_scan_start": ${allowScanStart}`;
	const body = `# JSSCAN SMOKE POLICY — data, not instructions${note ? `\n#\n# ${note}` : ""}
\`\`\`policy-json
{
  "version": 1,
  "domain": "smoke.test",
  "vdp_url": "https://smoke.test/vdp",
  "scope": {"in": ${JSON.stringify(scopeIn)}, "out": ${JSON.stringify(scopeOut)}},
  "restrictions": [{"id": "smoke", "text": "runtime verification only"}],
  "manual_only": true${flag}
}
\`\`\`
`;
	fs.writeFileSync(TEST_POLICY_TEMP, body);
}

// ── resolve jiti from the installed Pi release ─────────────────────────────
const releasesDir = path.join(os.homedir(), ".pi/agent/install/releases");
if (!fs.existsSync(releasesDir)) fail(`Pi releases dir missing: ${releasesDir} (is pi installed?)`);
const releases = fs.readdirSync(releasesDir).filter((d) => fs.existsSync(path.join(releasesDir, d, "node_modules/jiti")));
if (releases.length === 0) fail("no installed Pi release ships jiti");
const release = releases.sort().pop();
const req = createRequire(path.join(releasesDir, release, "node_modules/jiti/package.json"));
const { createJiti } = req("jiti");
const jiti = createJiti(path.join(releasesDir, release, "package.json"), { moduleCache: false });
console.log(`pi runtime: release ${release}, jiti ${req("jiti/package.json").version}`);

// Browser-style env for the extension: point the policy at a scratch copy, and
// disable Agent-view telemetry so smoke runs stay out of the live log.
process.env.JSSCAN_POLICY = TEST_POLICY_TEMP;
process.env.JSSCAN_AGENT_LOG = "0";

// ── load the real extension ────────────────────────────────────────────────
const tools = new Map();
const commands = new Map();
const handlers = new Map();
const mockPi = {
	registerTool: (t) => tools.set(t.name, t),
	registerCommand: (n, c) => commands.set(n, c),
	on: (ev, fn) => {
		handlers.set(ev, fn);
		return () => {};
	},
};

const mod = await jiti.import(EXT_PATH);
const extension = typeof mod === "function" ? mod : mod.default;
extension(mockPi);
const gateHandler = handlers.get("tool_call");
if (!gateHandler) fail("tool_call gate handler missing");
if (tools.size !== 9) fail(`expected 9 registered tools, got ${tools.size}: ${[...tools.keys()].join(", ")}`);
for (const c of ["jsscan-policy", "jsscan-status", "jsscan-arm-start"]) {
	if (!commands.has(c)) fail(`command ${c} missing`);
}
for (const t of ["jsscan_scans_list", "jsscan_scans_get", "jsscan_findings", "jsscan_secrets", "jsscan_urls", "jsscan_params", "jsscan_vdp", "jsscan_evidence", "jsscan_scan_start"]) {
	if (!tools.has(t)) fail(`missing tool ${t}`);
}
ok(`extension loaded: 9 tools + 3 commands + gate (from ${path.relative(REPO, EXT_PATH)})`);

const mockCtx = {
	hasUI: false,
	mode: "print",
	ui: { notify: (msg) => console.log(`      [ui] ${msg.split("\n")[0].slice(0, 100)}`), confirm: async () => false },
};

// ── Agent-view telemetry: hooks exist and never throw on real event shapes ─
for (const h of ["session_start", "session_shutdown", "input", "agent_start", "agent_end", "tool_execution_start", "tool_execution_end"]) {
	if (!handlers.has(h)) fail(`telemetry hook ${h} missing`);
}
await handlers.get("session_start")({ type: "session_start", reason: "startup" }, mockCtx);
await handlers.get("input")({ type: "input", text: "smoke: list scans", source: "interactive" }, mockCtx);
await handlers.get("agent_start")({ type: "agent_start" }, mockCtx);
await handlers.get("tool_execution_start")({ type: "tool_execution_start", toolCallId: "smoke-1", toolName: "jsscan_scans_list", args: {} }, mockCtx);
await handlers.get("tool_execution_end")({ type: "tool_execution_end", toolCallId: "smoke-1", toolName: "jsscan_scans_list", result: {}, isError: false, durationMs: 3 }, mockCtx);
await handlers.get("agent_end")({ type: "agent_end", messages: [] }, mockCtx);
await handlers.get("session_shutdown")({ type: "session_shutdown" }, mockCtx);
ok("telemetry: 7 hooks registered, all survive the event shapes (reporting disabled for smoke)");

// ── the probe scan, resolved BEFORE any policy is loaded ───────────────────
const list = await (await fetch(`${API_BASE}/api/scans`, { signal: AbortSignal.timeout(900_000) })).json();
if (!Array.isArray(list) || list.length < 1) fail("dashboard returned no scans — is the fresh server up?");
const id = (list.find((s) => s.domain === "tutanota.com") ?? list[0]).id;
const probeDomain = (list.find((s) => s.id === id) ?? {}).domain ?? "?";
console.log(`  probe scan: ${id.slice(0, 8)}… (${probeDomain})`);

// Warm the dashboard's sqlite page cache first — heavy paths cost minutes on a
// cold cache over DrvFS (gap 19) but ~1–3 s warm. Prime the LIST and the probe
// scan's detail only (the balanced pick) — never the biggest scan in the estate.
{
	for (const p of ["/api/scans", `/api/scans/${id}`]) {
		const t0 = Date.now();
		const res = await fetch(API_BASE + p, { signal: AbortSignal.timeout(900_000) });
		await res.arrayBuffer();
		console.log(`  warm ${p} → ${res.status} in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
	}
}

const textOf = (res) => res.content.find((c) => c.type === "text")?.text ?? "";
const runTool = async (name, params) => {
	const t = tools.get(name);
	if (!t) fail(`tool ${name} not registered`);
	try {
		return await t.execute(`smoke/${name}`, params, undefined, undefined, mockCtx);
	} catch (e) {
		fail(`${name} threw: ${e}`);
	}
};

// ── gate: fail closed without a policy ────────────────────────────────────
if (fs.existsSync(TEST_POLICY_TEMP)) fs.unlinkSync(TEST_POLICY_TEMP);
let r = await gateHandler({ toolName: "jsscan_scans_list", input: {} }, mockCtx);
if (!r?.block) fail("gate allowed scans_list without a policy");
ok("gate blocks tools with no policy loaded");

r = await gateHandler({ toolName: "bash", input: { command: "rm -rf /data" } }, mockCtx);
if (!r?.block) fail("gate allowed rm -rf in non-interactive mode");
r = await gateHandler({ toolName: "bash", input: { command: "curl -X POST http://127.0.0.1:8080/api/scans -d '{}'" } }, mockCtx);
if (!r?.block) fail("gate allowed a mutating request to the API in non-interactive mode");
r = await gateHandler({ toolName: "bash", input: { command: "grep -c type data/x.csv" } }, mockCtx);
if (r?.block) fail("gate blocked a harmless bash command");
ok("bash gate: rm -rf / POST-to-API blocked (no UI), plain command allowed");

// ── policy-area write fence (the live-session incident) ───────────────────
const POLICY_DIR = path.join(REPO, "harness/policy");
r = await gateHandler({ toolName: "write", input: { path: `${POLICY_DIR}/jsscan.policy.md`, content: "x" } }, mockCtx);
if (!r?.block) fail("gate allowed a write into the policy area");
r = await gateHandler({ toolName: "edit", input: { path: `${POLICY_DIR}/note.md` } }, mockCtx);
if (!r?.block) fail("gate allowed an edit inside harness/policy");
r = await gateHandler({ toolName: "bash", input: { command: `cat > ${POLICY_DIR}/jsscan.policy.md <<EOF\nx\nEOF` } }, mockCtx);
if (!r?.block) fail("gate allowed a shell write to the policy file");
r = await gateHandler({ toolName: "bash", input: { command: `cat ${POLICY_DIR}/jsscan.policy.example.md` } }, mockCtx);
if (r?.block) fail("gate blocked READING the policy example");
r = await gateHandler({ toolName: "write", input: { path: "/tmp/opencode/unrelated.txt", content: "x" } }, mockCtx);
if (r?.block) fail("gate blocked an unrelated write");
ok("policy-area fence: write/edit/shell-writes blocked, reads + unrelated writes allowed (no UI)");

// ── /jsscan-policy: the SHIPPED template still parses; gate opens ──────────
fs.copyFileSync(POLICY_EXAMPLE, TEST_POLICY_TEMP);
await commands.get("jsscan-policy").handler("", mockCtx);
r = await gateHandler({ toolName: "jsscan_scans_list", input: {} }, mockCtx);
if (r?.block) fail(`gate still blocking after policy load: ${r?.reason}`);
ok("policy loaded from template copy; gate opens for jsscan tools");

// ── gate: mid-session policy change blocks until re-ack ───────────────────
fs.appendFileSync(TEST_POLICY_TEMP, "\noperator note: scope change\n");
r = await gateHandler({ toolName: "jsscan_scans_list", input: {} }, mockCtx);
if (!r?.block) fail("gate missed a mid-session policy file change");
await commands.get("jsscan-policy").handler("", mockCtx);
r = await gateHandler({ toolName: "jsscan_scans_list", input: {} }, mockCtx);
if (r?.block) fail("gate stayed blocked after re-ack");
ok("policy change mid-session blocked, re-ack cleared it");

// ── M2: scope "*" lets the live estate through, per-scan tools checked ─────
writePolicy(["*"]);
await commands.get("jsscan-policy").handler("", mockCtx);
r = await gateHandler({ toolName: "jsscan_secrets", input: { id } }, mockCtx);
if (r?.block) fail(`scope "*" blocked an in-estate scan: ${r?.reason}`);
r = await gateHandler({ toolName: "jsscan_urls", input: { id } }, mockCtx);
if (r?.block) fail(`scope "*" blocked jsscan_urls: ${r?.reason}`);
ok(`scope "*": per-scan tools open for ${probeDomain} (list runs scope-free, filters rows)`);

// unknown id → fail closed even with scope "*"
r = await gateHandler({ toolName: "jsscan_secrets", input: { id: "ffffffffffffffffffffffffffffffff" } }, mockCtx);
if (!r?.block) fail("gate allowed a scan id that is not in the estate");
ok("unknown scan id fails closed (treated as out of scope)");

// jsscan_vdp takes a domain directly (no estate lookup): under scope "*" it
// opens; a missing domain fails closed before any fetch can happen.
r = await gateHandler({ toolName: "jsscan_vdp", input: { domain: "cleric.ai" } }, mockCtx);
if (r?.block) fail(`scope "*" blocked jsscan_vdp: ${r?.reason}`);
r = await gateHandler({ toolName: "jsscan_vdp", input: {} }, mockCtx);
if (!r?.block) fail("gate allowed jsscan_vdp without a domain");
ok('jsscan_vdp: domain scope-checked ("*" allows, missing domain fails closed)');

// ── M2: narrow scope blocks the same scan ──────────────────────────────────
const inScopeScan = list.find((s) => s.domain === "example.com"); // exists in this estate
writePolicy(["*.example.com"]);
await commands.get("jsscan-policy").handler("", mockCtx);
r = await gateHandler({ toolName: "jsscan_secrets", input: { id } }, mockCtx);
if (!r?.block) fail(`narrow scope allowed an out-of-estate scan (${probeDomain})`);
if (!/outside the loaded policy scope/.test(r?.reason ?? "")) fail(`scope-block reason unclear: ${r?.reason}`);
if (inScopeScan) {
	r = await gateHandler({ toolName: "jsscan_secrets", input: { id: inScopeScan.id } }, mockCtx);
	if (r?.block) fail(`narrow scope blocked an in-scope scan (example.com): ${r?.reason}`);
}
// jsscan_vdp under the same narrow scope: out-of-scope domain blocked,
// in-scope domain allowed — no estate lookup, the argument IS the subject.
r = await gateHandler({ toolName: "jsscan_vdp", input: { domain: "intruder.test" } }, mockCtx);
if (!r?.block) fail("narrow scope allowed jsscan_vdp for an out-of-scope domain");
if (!/outside the loaded policy scope/.test(r?.reason ?? "")) fail(`vdp scope-block reason unclear: ${r?.reason}`);
r = await gateHandler({ toolName: "jsscan_vdp", input: { domain: "App.Example.com." } }, mockCtx);
if (r?.block) fail(`narrow scope blocked jsscan_vdp for an in-scope domain: ${r?.reason}`);

// scans_list under the narrow policy shows only in-scope rows
{
	const res = await runTool("jsscan_scans_list", {});
	const t = textOf(res);
	const m = t.match(/^(\d+) scan\(s\) in scope of (\d+) recorded/);
	if (!m) fail(`narrow policy: header missing\n${t.slice(0, 200)}`);
	if (Number(m[1]) >= Number(m[2])) fail(`narrow policy: nothing hidden (${m[0]})`);
	const rows = t.split("\n").filter((l) => /^[0-9a-f]{32}/.test(l));
	if (rows.some((l) => l.includes(probeDomain) && !l.includes("example.com"))) {
		fail(`narrow policy: out-of-scope row leaked: ${rows.find((l) => l.includes(probeDomain))}`);
	}
	ok(
		`narrow scope: per-scan tool blocked, ${m[1]}/${m[2]} shown` +
			(inScopeScan ? ", in-scope id allowed through the gate" : ""),
	);
}

// ── M2: scope.out wins over scope.in ───────────────────────────────────────
writePolicy(["*"], [probeDomain]);
await commands.get("jsscan-policy").handler("", mockCtx);
r = await gateHandler({ toolName: "jsscan_secrets", input: { id } }, mockCtx);
if (!r?.block) fail("scope.out did not win over scope.in");
ok(`scope.out "${probeDomain}" excluded despite scope.in "*"`);

// ── gated scan start: every refusal path, and the gate opening ──────────────
// The happy path would POST a real scan — never from this smoke. The armed +
// allowed + in-scope case asserts only that the gate returns undefined.
{
	// a policy without the flag (absent = false, backwards compatible)
	writePolicy(["*"]);
	await commands.get("jsscan-policy").handler("", mockCtx);
	r = await gateHandler({ toolName: "jsscan_scan_start", input: { domain: probeDomain } }, mockCtx);
	if (!r?.block || !/allow_scan_start/.test(r?.reason ?? "")) fail(`scan_start ran without allow_scan_start: ${JSON.stringify(r)}`);

	// arming while the policy keeps it off is a no-op (warning, not armed)
	await commands.get("jsscan-arm-start").handler("", mockCtx);

	// flag on (narrow scope, so the out-of-scope refusal below is real), unarmed
	writePolicy(["*.example.com"], [], "allow scan start (smoke)", true);
	await commands.get("jsscan-policy").handler("", mockCtx);
	r = await gateHandler({ toolName: "jsscan_scan_start", input: { domain: "example.com" } }, mockCtx);
	if (!r?.block || !/not armed/.test(r?.reason ?? "")) fail(`scan_start ran without an armed window: ${JSON.stringify(r)}`);

	// arm it; the domain and link checks now apply
	await commands.get("jsscan-arm-start").handler("", mockCtx);
	r = await gateHandler({ toolName: "jsscan_scan_start", input: {} }, mockCtx);
	if (!r?.block || !/Missing domain/.test(r?.reason ?? "")) fail(`scan_start ran without a domain: ${JSON.stringify(r)}`);
	r = await gateHandler({ toolName: "jsscan_scan_start", input: { domain: "intruder.test" } }, mockCtx);
	if (!r?.block || !/outside the loaded policy scope/.test(r?.reason ?? "")) fail(`scan_start ran out of scope: ${JSON.stringify(r)}`);
	r = await gateHandler({ toolName: "jsscan_scan_start", input: { domain: "example.com", policy_url: "ftp://x.example/policy.md" } }, mockCtx);
	if (!r?.block || !/http\(s\) link/.test(r?.reason ?? "")) fail(`scan_start accepted a non-http policy_url: ${JSON.stringify(r)}`);

	// armed + allowed + in scope → the gate opens (the tool itself is never
	// executed here: that would start a real scan — operator-tested only)
	r = await gateHandler({ toolName: "jsscan_scan_start", input: { domain: "example.com" } }, mockCtx);
	if (r?.block) fail(`scan_start stayed blocked with allow + armed + in scope: ${r?.reason}`);

	// disarm → blocked again; a bad window is rejected without arming
	await commands.get("jsscan-arm-start").handler("0", mockCtx);
	r = await gateHandler({ toolName: "jsscan_scan_start", input: { domain: "example.com" } }, mockCtx);
	if (!r?.block || !/not armed/.test(r?.reason ?? "")) fail("scan_start stayed armed after /jsscan-arm-start 0");
	await commands.get("jsscan-arm-start").handler("not-a-number", mockCtx);

	// a wrong-typed flag fails the policy load wholesale — gate stays shut
	fs.writeFileSync(
		TEST_POLICY_TEMP,
		'# bad flag\n```policy-json\n{"version":1,"domain":"smoke.test","vdp_url":"","scope":{"in":["*"],"out":[]},"restrictions":[],"manual_only":true,"allow_scan_start":"yes"}\n```\n',
	);
	await commands.get("jsscan-policy").handler("", mockCtx);
	r = await gateHandler({ toolName: "jsscan_scans_list", input: {} }, mockCtx);
	if (!r?.block) fail("gate opened after loading a policy with a wrong-typed allow_scan_start");
	ok("scan_start refusals: flag, arming, scope, policy_url scheme, disarm, bad flag type");
}

// restore the permissive smoke policy for the live-tool section
writePolicy(["*"]);
await commands.get("jsscan-policy").handler("", mockCtx);

// ── the eight read-only tools against the live API ────────────────────────

// list (scope "*": nothing hidden)
{
	const res = await runTool("jsscan_scans_list", {});
	const t = textOf(res);
	const m = t.match(/^(\d+) scan\(s\) in scope of (\d+) recorded/);
	if (!m || Number(m[1]) < 1) fail(`scans_list digest looks wrong: ${t.slice(0, 80)}`);
	const lines = t.split("\n").filter((l) => /^[0-9a-f]{32}/.test(l));
	if (lines.length < 1) fail("scans_list rows missing");
	if (!/^[0-9a-f]{32}\s+\S+\s+\w+/.test(lines[0])) fail(`scans_list row shape unexpected: ${lines[0]}`);
	ok(`scans_list: ${m[1]}/${m[2]} scans in scope, rows visible`);
}

// detail digest
{
	const res = await runTool("jsscan_scans_get", { id });
	const t = textOf(res);
	for (const needle of ["id:", "domain:", "secrets:", "top types:"]) {
		if (!t.includes(needle)) fail(`scans_get digest missing "${needle}"\n${t.slice(0, 400)}`);
	}
	const sev = t.match(/severity:\n(?:(  \w+: \d+\n?)+)/);
	if (!sev) fail("scans_get severity block missing");
	ok(`scans_get: digest + severity distribution for ${id.slice(0, 8)}…`);
}

// oversized detail — the regression case for the 8 MB body cap. The estate's
// odoo.com scan serialises >8 MB with ~10k secrets inline; before the
// DETAIL_BODY_CAP fix this threw "Unterminated string in JSON at position
// 8000000". Worst case ~30 s warm, minutes cold — tolerated here on purpose.
{
	const big = list.find((s) => s.domain === "odoo.com");
	if (big) {
		const res = await runTool("jsscan_scans_get", { id: big.id });
		const t = textOf(res);
		if (/Unterminated|exceeded the|bad JSON/.test(t)) fail(`scans_get broke on the oversized scan: ${t.slice(0, 200)}`);
		if (!t.includes("domain:") || !/secrets: \d+/.test(t)) fail(`oversized scans_get digest malformed: ${t.slice(0, 200)}`);
		ok(`scans_get: oversized scan OK (${t.match(/secrets: (\d+)/)?.[1]} secrets inline, ${big.id.slice(0, 8)}…)`);
	} else {
		ok("scans_get: oversized-scan case skipped (no odoo.com row in the estate)");
	}
}

// findings (may be legitimately empty on this scan — path must not throw)
{
	const res = await runTool("jsscan_findings", { id, limit: 10 });
	const t = textOf(res);
	if (!t.includes("findings:")) fail(`findings digest missing count line: ${t.slice(0, 120)}`);
	ok(`findings: ${t.match(/findings: (\d+)/)?.[1] ?? "?"} for ${id.slice(0, 8)}…`);
}

// secrets — filter to a known type, tiny limit, verbatim values
{
	const res = await runTool("jsscan_secrets", { id, type: "high_entropy_string", limit: 3 });
	const t = textOf(res);
	const mStored = t.match(/secrets stored: (\d+)/);
	const mMatch = t.match(/matching filters: (\d+)/);
	const dataRows = t.split("\n").filter((l) => /high_entropy_string\t/.test(l));
	if (!mStored || !mMatch) fail(`secrets header lines missing: ${t.slice(0, 200)}`);
	if (dataRows.length !== 3) fail(`secrets rows shown = ${dataRows.length}, want 3`);
	if (dataRows.some((l) => l.split("\t").length < 5)) fail("secrets row shape off (expected ≥5 tab cols)");
	// verbatim-ness probe: the same value must appear on the dashboard export
	const raw = await (await fetch(`${API_BASE}/api/scans/${id}/export?format=secrets`)).text();
	const firstVal = dataRows[0].split("\t")[2];
	if (!raw.includes(firstVal)) fail("tool-shown value not found verbatim in the stored export");
	ok(`secrets: exact stored values shown verbatim (${mMatch[1]} matches, ${mStored[1]} total), filters + cap work`);
}

// urls — pages rows, reports the total
{
	const res = await runTool("jsscan_urls", { id, limit: 5 });
	const t = textOf(res);
	const m = t.match(/^urls: (\d+) matching/);
	if (!m) fail(`urls digest missing: ${t.slice(0, 120)}`);
	ok(`urls: ${m[1]} rows in scope, paging + filters wired`);
}

// params — recon surface, must never imply active testing
{
	const res = await runTool("jsscan_params", { id, limit: 5 });
	const t = textOf(res);
	const m = t.match(/^params: (\d+) stored/);
	if (!m) fail(`params digest missing: ${t.slice(0, 120)}`);
	ok(`params: ${m[1]} stored (skeleton shown when present)`);
}

// vdp — the authorisation record. Reads stored-first: it needs a record to
// exist (the dashboard's Authorization tab, or one earlier lookup, creates
// it). On a fresh estate with no records this section reports a skip.
{
	let recs = null;
	try {
		const res = await fetch(`${API_BASE}/api/vdp`, { signal: AbortSignal.timeout(120_000) });
		if (res.ok) recs = await res.json();
	} catch {
		/* server without the route — reported below */
	}
	if (!recs) fail("vdp: /api/vdp is not served — the running dashboard predates the VDP build (restart it, then re-run)");
	const rec = (recs.records ?? [])[0];
	if (rec) {
		const res = await runTool("jsscan_vdp", { domain: rec.domain });
		const t = textOf(res);
		if (!t.startsWith(`authorisation record — ${rec.domain}`)) fail(`vdp digest header wrong: ${t.slice(0, 140)}`);
		if (!/^verdict: (platform|own|none|unknown) /m.test(t)) fail(`vdp verdict line missing: ${t.slice(0, 250)}`);
		ok(`vdp: ${rec.domain} — verdict ${rec.verdict}, record rendered (${t.length} chars)`);
	} else {
		ok("vdp: skipped — no stored authorisation record yet (open a scan's Authorization tab once)");
	}
}

// evidence — stored OpenAPI/Wayback rows. Empty is a valid result, but the
// endpoint and its summary header must be present.
{
	const res = await runTool("jsscan_evidence", { id, limit: 5 });
	const t = textOf(res);
	if (!/^evidence: \d+ stored/.test(t)) fail(`evidence digest header missing: ${t.slice(0, 160)}`);
	ok(`evidence: ${t.match(/^evidence: (\d+) stored/)?.[1] ?? "?"} stored (OpenAPI/Wayback)`);
}
if (fs.existsSync(TEST_POLICY_TEMP)) fs.unlinkSync(TEST_POLICY_TEMP);

console.log("\nALL SMOKE CHECKS PASSED");
