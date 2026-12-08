/**
 * Dashboard smoke test — the pages must actually render.
 *
 * Run: node harness/tests/dashboard-smoke.mjs   (dashboard on 127.0.0.1:8080)
 *
 * The dashboard is a single-page app: a failure in one view leaves the
 * previous view on screen, so a half-broken dashboard looks like "the page
 * does not load" and nothing says why. The build-drift watch once threw a
 * temporal-dead-zone error at init — the launch page rendered, and every
 * other page then failed on constants that were never initialised, silently.
 *
 * This test loads the REAL served module graph (app.js + its lazy chunks)
 * into a minimal but real DOM — a node tree with the child/sibling/text
 * semantics Svelte 5's renderer requires — and drives the real router, so
 * an init-time throw or a view that fails to render fails here instead of
 * in the browser. (The previous innerHTML-string shim predated Svelte 5's
 * native rendering and the ESM chunk graph; it could not parse either.)
 *
 * No dependencies beyond Node >= 18 (global WebSocket/fetch). Real HTTP is
 * used for the API, so the payload shape is exercised too.
 */

import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { pathToFileURL } from "node:url";

const BASE = (process.env.JSSCAN_API ?? "http://127.0.0.1:8080").replace(/\/+$/, "");

let failures = 0;
function ok(msg) { console.log(`  ok — ${msg}`); }
function fail(msg) { failures++; console.error(`FAIL: ${msg}`); }

// ── a DOM small enough to be honest, real enough for Svelte 5 ──────────────
// Svelte 5 walks parent/firstChild/nextSibling, clones template content,
// sets text via nodeValue, patches attributes/classes, and delegates
// clicks. The shim models exactly that: Elements with children arrays,
// Text/Comment leaves, DocumentFragment templates, and event delegation
// registrations recorded per element (handlers are invoked by the test
// through the same closest()-based dispatch the browser would do).

const ELEMENT_NODE = 1, TEXT_NODE = 3, COMMENT_NODE = 8, DOCUMENT_FRAGMENT_NODE = 11;

class ShimNode {
	constructor(nodeType, nodeName) {
		this.nodeType = nodeType;
		this.nodeName = nodeName;
		this.parentNode = null;
		this.childNodes = [];
		this._h = {}; // type -> handler fns (delegation + direct)
	}
	get firstChild() { return this.childNodes[0] ?? null; }
	get lastChild() { return this.childNodes[this.childNodes.length - 1] ?? null; }
	get nextSibling() {
		if (!this.parentNode) return null;
		const i = this.parentNode.childNodes.indexOf(this);
		return this.parentNode.childNodes[i + 1] ?? null;
	}
	get previousSibling() {
		if (!this.parentNode) return null;
		const i = this.parentNode.childNodes.indexOf(this);
		return i > 0 ? this.parentNode.childNodes[i - 1] : null;
	}
	appendChild(node) {
		if (node.parentNode) node.parentNode.removeChild(node);
		node.parentNode = this;
		this.childNodes.push(node);
		return node;
	}
	insertBefore(node, ref) {
		if (!ref) return this.appendChild(node);
		if (node.parentNode) node.parentNode.removeChild(node);
		const i = this.childNodes.indexOf(ref);
		if (i < 0) throw new Error("insertBefore: reference node not found");
		node.parentNode = this;
		this.childNodes.splice(i, 0, node);
		return node;
	}
	removeChild(node) {
		const i = this.childNodes.indexOf(node);
		if (i < 0) throw new Error("removeChild: node not found");
		this.childNodes.splice(i, 1);
		node.parentNode = null;
		return node;
	}
	remove() { if (this.parentNode) this.parentNode.removeChild(this); }
	before(node) { if (this.parentNode) this.parentNode.insertBefore(node, this); }
	after(node) {
		if (!this.parentNode) return;
		const next = this.nextSibling;
		if (next) this.parentNode.insertBefore(node, next);
		else this.parentNode.appendChild(node);
	}
	replaceWith(node) {
		if (!this.parentNode) return;
		this.parentNode.insertBefore(node, this);
		this.remove();
	}
	get ownerDocument() { return document; }
	get textContent() {
		if (this.nodeType === TEXT_NODE || this.nodeType === COMMENT_NODE) return this._data ?? "";
		return this.childNodes.map((c) => c.textContent).join("");
	}
	set textContent(v) {
		if (this.nodeType === TEXT_NODE || this.nodeType === COMMENT_NODE) { this._data = String(v ?? ""); return; }
		for (const c of [...this.childNodes]) this.removeChild(c);
		if (v) this.appendChild(new ShimText(String(v)));
	}
	addEventListener(type, fn) { (this._h[type] ||= []).push(fn); }
	removeEventListener(type, fn) {
		const arr = this._h[type];
		if (arr) { const i = arr.indexOf(fn); if (i >= 0) arr.splice(i, 1); }
	}
	dispatchEvent(ev) {
		// Bubble like a browser: target -> ancestors -> document -> window.
		// Svelte's delegated handlers live on ancestors, are invoked as
		// fn.call(ancestor, ev) with `this` = the ancestor (they read
		// this.ownerDocument), and walk ev.composedPath() — so handlers
		// must be bound and the path must exist, or clicks never land.
		const target = ev.target || this;
		try { Object.defineProperty(ev, "target", { value: target, configurable: true }); } catch { /* already set */ }
		let node = this;
		const chain = [];
		while (node) { chain.push(node); node = node.parentNode; }
		const path = [...chain, document, window];
		try {
			Object.defineProperty(ev, "composedPath", { value: () => path, configurable: true });
		} catch { /* real Event: composedPath already exists */ }
		for (const n of chain) {
			try { Object.defineProperty(ev, "currentTarget", { value: n, configurable: true }); } catch { /* noop */ }
			for (const fn of [...(n._h?.[ev.type] || [])]) fn.call(n, ev);
			if (ev.__stop) break;
		}
		if (!ev.__stop) {
			try { Object.defineProperty(ev, "currentTarget", { value: document, configurable: true }); } catch { /* noop */ }
			for (const fn of [...(docHandlers[ev.type] || [])]) fn.call(document, ev);
			try { Object.defineProperty(ev, "currentTarget", { value: window, configurable: true }); } catch { /* noop */ }
			for (const fn of [...(winHandlers[ev.type] || [])]) fn.call(window, ev);
		}
		return true;
	}
	contains(node) {
		let n = node;
		while (n) { if (n === this) return true; n = n.parentNode; }
		return false;
	}
	// Delegated-click lookup, browser-shaped for the selectors the app uses.
	closest(sel) {
		let n = this;
		while (n) {
			if (n.nodeType === ELEMENT_NODE && matchSimple(n, sel)) return n;
			n = n.parentNode;
		}
		return null;
	}
	querySelector(sel) { return queryAll(this, sel)[0] ?? null; }
	querySelectorAll(sel) { return queryAll(this, sel); }
	getBoundingClientRect() { return { top: 0, left: 0, width: 0, height: 0, bottom: 0, right: 0 }; }
	focus() {}
	blur() {}
	scrollIntoView() {}
	click() { this.dispatchEvent({ type: "click", target: this, preventDefault() {}, stopPropagation() { this.__stop = true; } }); }
}

class ShimText extends ShimNode {
	constructor(data = "") { super(TEXT_NODE, "#text"); this._data = String(data); }
	get nodeValue() { return this._data; }
	set nodeValue(v) { this._data = String(v ?? ""); }
	get data() { return this._data; }
	set data(v) { this._data = String(v ?? ""); }
	cloneNode() { return new ShimText(this._data); }
}

class ShimComment extends ShimNode {
	constructor(data = "") { super(COMMENT_NODE, "#comment"); this._data = String(data); }
	get nodeValue() { return this._data; }
	set nodeValue(v) { this._data = String(v ?? ""); }
	cloneNode() { return new ShimComment(this._data); }
}

class ShimElement extends ShimNode {
	constructor(tag) {
		super(ELEMENT_NODE, String(tag).toUpperCase());
		this.tagName = this.nodeName;
		this._attrs = new Map();
		this.dataset = {};
		this.style = {};
		this.value = "";
		this.checked = false;
		this.disabled = false;
		this.selected = false;
		this.content = null; // <template> only
		// <select>: Svelte iterates .options and syncs selectedIndex.
		if (this.tagName === "SELECT") {
			Object.defineProperty(this, "options", {
				get() { return this.childNodes.filter((c) => c.tagName === "OPTION" || c.tagName === "OPTGROUP"); },
			});
			Object.defineProperty(this, "selectedIndex", {
				get() {
					const opts = this.childNodes.filter((c) => c.tagName === "OPTION");
					const i = opts.findIndex((o) => o.selected);
					return i >= 0 ? i : 0;
				},
				set(v) {
					this.childNodes.filter((c) => c.tagName === "OPTION").forEach((o, i) => { o.selected = i === v; });
				},
			});
		}
		this._classSet = new Set();
		this.classList = {
			add: (...cs) => cs.forEach((c) => this._classSet.add(c)),
			remove: (...cs) => cs.forEach((c) => this._classSet.delete(c)),
			toggle: (c, force) => { if (force === undefined) { this._classSet.has(c) ? this._classSet.delete(c) : this._classSet.add(c); } else force ? this._classSet.add(c) : this._classSet.delete(c); },
			contains: (c) => this._classSet.has(c),
		};
	}
	get id() { return this._attrs.get("id") || ""; }
	set id(v) { this._attrs.set("id", String(v)); }
	get className() { return [...this._classSet].join(" "); }
	set className(v) {
		this._classSet = new Set(String(v ?? "").split(/\s+/).filter(Boolean));
		this._attrs.set("class", String(v ?? ""));
	}
	setAttribute(name, value) {
		this._attrs.set(name, String(value ?? ""));
		if (name === "class") this._classSet = new Set(String(value).split(/\s+/).filter(Boolean));
		if (name === "value") this.value = String(value);
		if (name === "checked") this.checked = true;
		if (name === "disabled") this.disabled = true;
		if (name === "selected") this.selected = true;
	}
	getAttribute(name) {
		if (name === "class") return this._classSet.size ? [...this._classSet].join(" ") : (this._attrs.get("class") ?? null);
		return this._attrs.has(name) ? this._attrs.get(name) : null;
	}
	hasAttribute(name) { return this._attrs.has(name); }
	removeAttribute(name) { this._attrs.delete(name); if (name === "class") this._classSet.clear(); }
	setAttributeNS(_ns, name, value) { this.setAttribute(name, value); }
	getAttributeNS() { return null; }
	removeAttributeNS() {}
	toggleAttribute(name, force) {
		const has = this.hasAttribute(name);
		const want = force === undefined ? !has : !!force;
		if (want) this.setAttribute(name, ""); else this.removeAttribute(name);
		return want;
	}
	// innerHTML: parse our own serialized markup back (the app sets it on
	// template elements and lazy hosts). A tiny parser for tags/text/attrs.
	// <template> is special: content goes to .content (a fragment), and
	// Svelte clones from content.firstChild — childNodes stays empty.
	set innerHTML(html) {
		const frag = parseHTML(String(html ?? ""));
		if (this.tagName === "TEMPLATE") {
			if (!this.content) this.content = new ShimFragment();
			for (const c of [...this.content.childNodes]) this.content.removeChild(c);
			for (const c of [...frag.childNodes]) this.content.appendChild(c);
			return;
		}
		for (const c of [...this.childNodes]) this.removeChild(c);
		for (const c of [...frag.childNodes]) this.appendChild(c);
	}
	get innerHTML() { return this.childNodes.map(serializeNode).join(""); }
	insertAdjacentHTML(_pos, html) {
		const frag = parseHTML(String(html ?? ""));
		for (const c of [...frag.childNodes]) this.appendChild(c);
	}
	cloneNode(deep) {
		const el = new ShimElement(this.tagName.toLowerCase());
		for (const [k, v] of this._attrs) el._attrs.set(k, v);
		el._classSet = new Set(this._classSet);
		el.dataset = { ...this.dataset };
		el.value = this.value;
		el.checked = this.checked;
		el.disabled = this.disabled;
		if (deep) for (const c of this.childNodes) el.appendChild(c.cloneNode(true));
		if (this.tagName === "TEMPLATE") {
			el.content = this.content ? this.content.cloneNode(true) : new ShimFragment();
		}
		return el;
	}
	// <template>.content is a DocumentFragment holding the parsed markup.
}

class ShimFragment extends ShimNode {
	constructor() { super(DOCUMENT_FRAGMENT_NODE, "#document-fragment"); }
	cloneNode(deep) {
		const f = new ShimFragment();
		if (deep) for (const c of this.childNodes) f.appendChild(c.cloneNode(true));
		return f;
	}
}

function parseHTML(html) {
	const root = new ShimFragment();
	const stack = [root];
	const VOID = new Set(["br", "hr", "img", "input", "link", "meta", "col", "wbr"]);
	const tokenRe = /<!--([\s\S]*?)-->|<![^>]*>|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:\s+[^<>]*?)?)(\/?)>|([^<]+)/g;
	let m;
	const top = () => stack[stack.length - 1];
	while ((m = tokenRe.exec(html)) !== null) {
		if (m[1] !== undefined) { top().appendChild(new ShimComment(m[1])); continue; }
		if (m[2]) { // closing tag: pop to match
			const name = m[2].toUpperCase();
			for (let i = stack.length - 1; i > 0; i--) {
				if (stack[i].nodeName === name) { stack.length = i; break; }
			}
			continue;
		}
		if (m[3]) {
			const el = new ShimElement(m[3]);
			const attrs = m[4] || "";
			for (const am of attrs.matchAll(/([a-zA-Z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+)))?/g)) {
				el.setAttribute(am[1], am[2] ?? am[3] ?? am[4] ?? "");
			}
			if (el.tagName === "TEMPLATE") el.content = new ShimFragment();
			top().appendChild(el);
			if (el.tagName === "TEMPLATE") { stack.push(el.content); continue; }
			if (!VOID.has(m[3].toLowerCase()) && m[5] !== "/") stack.push(el);
			continue;
		}
		if (m[6]) top().appendChild(new ShimText(m[6].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&").replace(/&quot;/g, '"')));
	}
	return root;
}

function escText(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
function escAttr(s) { return escText(s).replace(/"/g, "&quot;"); }
function serializeNode(n) {
	if (n.nodeType === TEXT_NODE) return escText(n._data);
	if (n.nodeType === COMMENT_NODE) return `<!--${n._data}-->`;
	if (n.nodeType === DOCUMENT_FRAGMENT_NODE) return n.childNodes.map(serializeNode).join("");
	const attrs = [...n._attrs.entries()].map(([k, v]) => (v === "" ? ` ${k}` : ` ${k}="${escAttr(v)}"`)).join("");
	if (n.tagName === "TEMPLATE") return `<template${attrs}>${n.content ? n.content.childNodes.map(serializeNode).join("") : ""}</template>`;
	const VOID = new Set(["BR", "HR", "IMG", "INPUT", "LINK", "META", "COL", "WBR"]);
	if (VOID.has(n.tagName)) return `<${n.tagName.toLowerCase()}${attrs}>`;
	return `<${n.tagName.toLowerCase()}${attrs}>${n.childNodes.map(serializeNode).join("")}</${n.tagName.toLowerCase()}>`;
}

// Selector support: tag, .class, #id, [attr], [attr=v], tag[attr=v], and
// space-separated descendant chains — enough for Svelte + this harness.
function matchSimple(el, sel) {
	let rest = sel.trim();
	const attrM = rest.match(/\[([^\]=]+)(?:=("[^"]*"|'[^']*'|[^\]]+))?\]/);
	if (attrM) {
		const name = attrM[1].trim();
		const want = attrM[2]?.replace(/^["']|["']$/g, "");
		if (want === undefined ? !el.hasAttribute(name) : el.getAttribute(name) !== want) return false;
		rest = (rest.slice(0, attrM.index) + rest.slice(attrM.index + attrM[0].length)).trim();
	}
	if (!rest) return true;
	if (rest.startsWith("#")) return el.id === rest.slice(1);
	if (rest.startsWith(".")) return el._classSet.has(rest.slice(1));
	return el.tagName === rest.toUpperCase();
}
function matchesChain(el, parts) {
	if (!matchSimple(el, parts[parts.length - 1])) return false;
	let ancestor = el.parentNode;
	for (let i = parts.length - 2; i >= 0; i--) {
		while (ancestor && !(ancestor.nodeType === ELEMENT_NODE && matchSimple(ancestor, parts[i]))) ancestor = ancestor.parentNode;
		if (!ancestor) return false;
		ancestor = ancestor.parentNode;
	}
	return true;
}
function queryAll(root, sel) {
	const parts = sel.trim().split(/\s+/);
	const out = [];
	(function walk(n) {
		for (const c of n.childNodes) {
			if (c.nodeType === ELEMENT_NODE && matchesChain(c, parts)) out.push(c);
			walk(c);
			if (c.nodeType === ELEMENT_NODE && c.tagName === "TEMPLATE" && c.content) walk(c.content);
		}
	})(root);
	return out;
}

// Document built from the real shell (index.html shape the app expects).
const documentElement = new ShimElement("html");
const headEl = new ShimElement("head");
const bodyEl = new ShimElement("body");
documentElement.appendChild(headEl);
documentElement.appendChild(bodyEl);
const appRoot = new ShimElement("div");
appRoot.id = "app";
bodyEl.appendChild(appRoot);
const buildMeta = new ShimElement("meta");
buildMeta.setAttribute("name", "jsscan-build");
buildMeta.content = "smoke-build";
headEl.appendChild(buildMeta);

const docHandlers = {};
const document = {
	nodeType: 9,
	documentElement,
	head: headEl,
	body: bodyEl,
	title: "",
	getElementById(id) { return queryAll(documentElement, `#${id}`)[0] ?? null; },
	querySelector(sel) {
		if (sel.includes("jsscan-build")) return buildMeta;
		return queryAll(documentElement, sel)[0] ?? null;
	},
	querySelectorAll(sel) { return queryAll(documentElement, sel); },
	getElementsByTagName(tag) {
		const want = String(tag).toUpperCase();
		const out = [];
		(function walk(n) {
			for (const c of n.childNodes) {
				if (c.nodeType === ELEMENT_NODE && (want === "*" || c.tagName === want)) out.push(c);
				walk(c);
				if (c.nodeType === ELEMENT_NODE && c.tagName === "TEMPLATE" && c.content) walk(c.content);
			}
		})(documentElement);
		return out;
	},
	getElementsByClassName(cls) { return queryAll(documentElement, `.${cls}`); },
	createElement(tag) { return new ShimElement(tag); },
	createElementNS(_ns, tag) { return new ShimElement(tag); },
	createTextNode(data) { return new ShimText(data); },
	createComment(data) { return new ShimComment(data); },
	createDocumentFragment() { return new ShimFragment(); },
	importNode(node, deep) { return node.cloneNode(deep); },
	addEventListener(type, fn) { (docHandlers[type] ||= []).push(fn); },
	removeEventListener(type, fn) { const a = docHandlers[type]; if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
};

const winHandlers = {};
const location = { hash: "", href: `${BASE}/`, reload() {}, origin: BASE };
const window = {
	document,
	location,
	addEventListener(type, fn) { (winHandlers[type] ||= []).push(fn); },
	removeEventListener(type, fn) { const a = winHandlers[type]; if (a) { const i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); } },
	dispatchEvent(ev) {
		// Real Event objects expose target/currentTarget as getters.
		try { Object.defineProperty(ev, "target", { value: ev.target || window, configurable: true }); } catch { /* already set */ }
		try { Object.defineProperty(ev, "currentTarget", { value: window, configurable: true }); } catch { /* noop */ }
		for (const fn of [...(winHandlers[ev.type] || [])]) fn(ev);
		return true;
	},
	setTimeout: (fn, ms) => setTimeout(fn, ms),
	clearTimeout: (id) => clearTimeout(id),
	setInterval: () => 0,
	clearInterval() {},
	matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
	getComputedStyle: () => ({ getPropertyValue: () => "" }),
	scrollTo() {},
	scrollY: 0,
	requestAnimationFrame: (fn) => setTimeout(fn, 0),
	cancelAnimationFrame: () => {},
	innerWidth: 1280,
	innerHeight: 800,
	devicePixelRatio: 1,
};
window.window = window;
window.globalThis = window;

const store = new Map();
const localStorage = {
	getItem: (k) => (store.has(k) ? store.get(k) : null),
	setItem: (k, v) => store.set(k, String(v)),
	removeItem: (k) => store.delete(k),
	clear: () => store.clear(),
};

// Bridge the shim onto the real globalThis (modules run there, not in a vm).
const realFetch = globalThis.fetch.bind(globalThis);
Object.defineProperties(globalThis, {
	window: { value: window, configurable: true, writable: true },
	document: { value: document, configurable: true, writable: true },
	location: { value: location, configurable: true, writable: true },
	localStorage: { value: localStorage, configurable: true, writable: true },
	navigator: { value: { clipboard: { writeText: async () => {} }, userAgent: "smoke" }, configurable: true },
	EventSource: { value: class { constructor() {} addEventListener() {} close() {} }, configurable: true },
	Element: { value: ShimElement, configurable: true },
	Node: { value: ShimNode, configurable: true },
	Text: { value: ShimText, configurable: true },
	Comment: { value: ShimComment, configurable: true },
	DocumentFragment: { value: ShimFragment, configurable: true },
	HTMLElement: { value: ShimElement, configurable: true },
	HTMLMediaElement: { value: ShimElement, configurable: true },
	MutationObserver: { value: class { observe() {} disconnect() {} takeRecords() { return []; } }, configurable: true },
	ResizeObserver: { value: class { observe() {} unobserve() {} disconnect() {} }, configurable: true },
	IntersectionObserver: { value: class { observe() {} unobserve() {} disconnect() {} }, configurable: true },
	CSS: { value: { escape: (s) => String(s).replace(/["\\]/g, "\\$&"), supports: () => false }, configurable: true },
	customElements: { value: { get: () => undefined, define() {}, upgrade() {} }, configurable: true },
	requestAnimationFrame: { value: (fn) => setTimeout(fn, 0), configurable: true },
	matchMedia: { value: window.matchMedia, configurable: true },
	getComputedStyle: { value: window.getComputedStyle, configurable: true },
	fetch: { value: (path, opts) => realFetch(typeof path === "string" && path.startsWith("/") ? BASE + path : path, opts), configurable: true, writable: true },
});
// Svelte caches firstChild/nextSibling getters off Node.prototype —
// provide them the browser way so those probes succeed honestly.
Object.defineProperty(ShimNode.prototype, "firstChild", { get() { return this.childNodes[0] ?? null; }, configurable: true });
Object.defineProperty(ShimNode.prototype, "nextSibling", {
	get() {
		if (!this.parentNode) return null;
		return this.parentNode.childNodes[this.parentNode.childNodes.indexOf(this) + 1] ?? null;
	},
	configurable: true,
});

const rejections = [];
process.on("unhandledRejection", (reason) => rejections.push(reason));

console.log(`dashboard smoke — ${BASE}\n`);

// Boot on a deep link, the way a bookmarked one does (see git history:
// evaluating with the hash already set is the only way to reach the
// init-time TDZ path the router-after-boot cannot see).
location.hash = "#/agent";

// ── load the served ESM graph ──────────────────────────────────────────────
// app.js imports lazy chunks; chunks import shared helpers back from
// "../app.js". Fetch recursively and rewrite relative specifiers to
// data: URLs (entry reserved first so cycles share one instance).
// Temp files (not data: URLs) so the app.js <-> chunks cycle resolves
// to one module instance each: placeholder files are written first,
// then rewritten in place with their final specifiers.
const moduleDir = mkdtempSync(join(tmpdir(), "jsscan-smoke-"));
writeFileSync(join(moduleDir, "package.json"), '{"type":"module"}\n');
const moduleUrls = new Map();
const modulePaths = new Map();
async function loadModule(rel) {
	if (moduleUrls.has(rel)) return moduleUrls.get(rel);
	const filePath = join(moduleDir, rel);
	mkdirSync(join(dirname(filePath)), { recursive: true });
	modulePaths.set(rel, filePath);
	writeFileSync(filePath, ""); // reserve the URL for cycles
	const url = pathToFileURL(filePath).href;
	moduleUrls.set(rel, url);
	const res = await fetch(`${BASE}/assets/${rel}`);
	if (!res.ok) throw new Error(`${rel} HTTP ${res.status}`);
	let code = await res.text();
	// Minified chunks use from"../app.js" (no space) — match loosely.
	const deps = [...code.matchAll(/(?:from|import)\s*\(?\s*["'](\.[^"']+)["']/g)].map((m) => m[1]);
	for (const dep of [...new Set(deps)]) await loadModule(resolveRel(rel, dep));
	const rewrite = (_m, kw, pre, dep) => `${kw}${pre}${relUrl(rel, dep)}`;
	code = code.replace(/(from|import)(\s*\(?\s*)["'](\.[^"']+)["']/g, rewrite);
	code = code.replace(/from\s*["'](\.[^"']+)["']/g, (_m, dep) => `from ${relUrl(rel, dep)}`);
	writeFileSync(filePath, code);
	return url;
}
function relUrl(fromRel, dep) {
	const target = resolveRel(fromRel, dep);
	return JSON.stringify(moduleUrls.get(target));
}
function resolveRel(fromRel, spec) {
	const dir = fromRel.includes("/") ? fromRel.slice(0, fromRel.lastIndexOf("/")) : "";
	const out = [];
	for (const p of (dir ? `${dir}/${spec}` : spec).split("/")) {
		if (p === "." || p === "") continue;
		else if (p === "..") out.pop();
		else out.push(p);
	}
	return out.join("/");
}

try {
	const entryUrl = await loadModule("app.js");
	await import(entryUrl);
	ok("app.js evaluated without throwing");
} catch (e) {
	fail(`app.js threw at init: ${e?.stack || e}`);
	process.exit(1);
}

await new Promise((r) => setTimeout(r, 500));

const appEl = document.getElementById("app");
const navHandlers = winHandlers["hashchange"] || [];
if (!navHandlers.length) {
	fail("the app registered no hashchange handler — the router is not wired");
} else {
	ok("the router is wired");
}

function pageText(el) {
	return el ? el.textContent.replace(/\s+/g, " ").trim() : "";
}
async function route(hash, needle, label) {
	location.hash = hash;
	try {
		for (const handler of [...navHandlers]) await handler();
	} catch (e) {
		fail(`${label} threw: ${e?.message || e}`);
		return;
	}
	// Lazy views resolve chunks asynchronously; give effects a tick, then
	// poll briefly for the marker (bounded, like the old 500ms settle).
	for (let i = 0; i < 20; i++) {
		const html = appEl.innerHTML;
		if (html.length >= 200 && (!needle || html.includes(needle) || pageText(appEl).includes(needle))) break;
		await new Promise((r) => setTimeout(r, 100));
	}
	const html = appEl.innerHTML;
	if (!html || html.length < 200) {
		fail(`${label} rendered nothing (${html.length} chars)`);
		return;
	}
	if (needle && !html.includes(needle) && !pageText(appEl).includes(needle)) {
		fail(`${label} did not render "${needle}" (${html.length} chars)`);
		return;
	}
	ok(`${label} rendered (${html.length} chars)`);
}

await route("#/", "tool-picker", "tool picker");
await route("#/scan", "start-form", "launch page");
await route("#/history", "select-all-scans", "run history");
await route("#/agent", "agent", "agent page");

// The scan page needs a real scan id. Pick a scan the minimal DOM can hold:
// the newest scan on a large estate can carry tens of thousands of rows.
let scanID = "";
try {
	const list = await (await fetch(`${BASE}/api/scans`)).json();
	for (const item of (list || []).slice(0, 10)) {
		try {
			const fp = await (await fetch(`${BASE}/api/scans/${encodeURIComponent(item.id)}/fingerprint`)).json();
			if ((fp?.params || 0) <= 3000 && (fp?.secrets || 0) <= 5000) {
				scanID = item.id;
				break;
			}
		} catch { /* try the next scan */ }
	}
	if (!scanID) scanID = list?.[0]?.id || "";
} catch { /* the route check below will report it */ }
if (scanID) {
	await route(`#/scan/${scanID}`, "scan-tabs", "scan page");

	if ((appEl.innerHTML || "").includes('id="render-btn"')) {
		ok("scan page wired the render action");
	} else {
		fail("scan page has no render button");
	}

	// Drive tabs through the real buttons (delegated clicks, browser-shaped).
	async function clickTab(tab) {
		const btn = document.querySelector(`#scan-tabs button[data-tab="${tab}"]`);
		if (!btn) { fail(`scan tab "${tab}" button missing`); return false; }
		btn.dispatchEvent({ type: "click", target: btn, preventDefault() {}, stopPropagation() { this.__stop = true; } });
		await new Promise((r) => setTimeout(r, 400));
		return true;
	}
	let prevTabHtml = "";
	for (const tab of ["tls", "nuclei", "params", "secrets", "modules"]) {
		if (!(await clickTab(tab))) continue;
		const html = appEl.innerHTML;
		if (process.env.JSSCAN_SMOKE_DEBUG) console.log(`[debug] tab "${tab}": ${html.length} chars :: ${html.slice(0, 160).replace(/\n/g, " ")}`);
		const active = document.querySelector(`#scan-tabs button[data-tab="${tab}"]`)?.classList?.contains("active");
		if (!html || html.length < 200) fail(`scan tab "${tab}" rendered nothing (${html.length} chars)`);
		else if (html.includes("Cannot read properties of null")) fail(`scan tab "${tab}" rendered an error panel`);
		else if (!active) fail(`scan tab "${tab}" click did not activate the tab (delegation broken?)`);
		else if (prevTabHtml && html === prevTabHtml) fail(`scan tab "${tab}" panel identical to previous tab — switch did not render`);
		else ok(`scan tab "${tab}" rendered (${html.length} chars)`);
		prevTabHtml = html;
	}

	// The Secrets tab's severity chips must narrow the table (regression:
	// grouped-by-value view ignored the chips and showed every value).
	// Rows arrive async (scanRows.ensure) — poll for chips, don't guess.
	// (The tab loop ends on Modules, so re-open Secrets first.)
	await clickTab("secrets");
	for (let i = 0; i < 30; i++) {
		if ((appEl.innerHTML.match(/data-ssev="(critical|high|medium|low|info)"/g) || []).length >= 2) break;
		await new Promise((r) => setTimeout(r, 250));
	}
	const secretsHTML = appEl.innerHTML;
	const sevChips = secretsHTML.match(/data-ssev="(critical|high|medium|low|info)"/g) || [];
	if (sevChips.length >= 2) {
		const rowCount = () => (appEl.innerHTML.match(/<tr[ >]/g) || []).length;
		const before = rowCount();
		const severity = sevChips[0].match(/data-ssev="([a-z]+)"/)[1];
		const chip = document.querySelector(`button[data-ssev="${severity}"]`);
		if (chip) chip.dispatchEvent({ type: "click", target: chip, preventDefault() {}, stopPropagation() { this.__stop = true; } });
		await new Promise((r) => setTimeout(r, 400));
		const after = rowCount();
		if (before > 1 && after >= before) {
			fail(`secrets severity chip "${severity}" did not filter the table (${before} → ${after} rows)`);
		} else {
			ok(`secrets severity chip "${severity}" filters the table (${before} → ${after} rows)`);
		}
	} else {
		ok("no secrets severity chips to drive (fewer than 2 severity buckets)");
	}

	// The Params tab's Binding chips must narrow the table.
	try {
		const body = await (await fetch(`${BASE}/api/scans/${scanID}/params?all=1`)).json();
		const rows = body?.params || [];
		const hasBound = rows.some((p) => p.bound);
		const hasUnbound = rows.some((p) => !p.bound);
		if (hasBound && hasUnbound) {
			await clickTab("params");
			await new Promise((r) => setTimeout(r, 500));
			const before = ((appEl.innerHTML || "").match(/<tr[ >]/g) || []).length;
			const chip = document.querySelector(`button[data-pbound="bound"]`);
			if (chip) chip.dispatchEvent({ type: "click", target: chip, preventDefault() {}, stopPropagation() { this.__stop = true; } });
			await new Promise((r) => setTimeout(r, 400));
			const after = ((appEl.innerHTML || "").match(/<tr[ >]/g) || []).length;
			if (before > 1 && after >= before) fail(`params bound chip did not filter the table (${before} → ${after} rows)`);
			else ok(`params bound chip filters the table (${before} → ${after} rows)`);
		} else {
			ok("no mixed bound/unbound params to drive the binding chip");
		}
	} catch (e) {
		fail(`params binding chip check failed: ${e?.message || e}`);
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
