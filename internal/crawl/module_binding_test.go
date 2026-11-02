package crawl

import (
	"testing"
)

func TestExtractModuleBindings(t *testing.T) {
	body := []byte(`
export const apiKey = "abc";
export function makeClient() {}
export { a, b as c };
export default function main() {}
module.exports = { token: 1, "secret": 2 };
exports.extra = 1;
Object.defineProperty(exports, "defined", {});
__webpack_require__.d(__webpack_exports__, { wp: () => wp, other: () => other });
import { apiKey as key, other } from "./config";
import def from "./default";
import * as cfg from "./cfg";
const { token: t } = require("./auth");
const mod = require("./mod");
const part = require("./part").part;
`)
	exps, imps := ExtractModuleBindings(body)
	have := map[string]bool{}
	for _, e := range exps {
		have[e.Name] = true
	}
	for _, want := range []string{"apiKey", "makeClient", "a", "c", "default", "token", "secret", "extra", "defined", "wp", "other"} {
		if !have[want] {
			t.Errorf("missing export %q in %+v", want, exps)
		}
	}
	found := map[string]ModuleImport{}
	for _, im := range imps {
		found[im.From] = im
	}
	checkNames := func(from string, want ...string) {
		t.Helper()
		im, ok := found[from]
		if !ok {
			t.Errorf("missing import from %q in %+v", from, imps)
			return
		}
		if len(im.Imported) != len(want) {
			t.Errorf("import %q names = %v, want %v", from, im.Imported, want)
			return
		}
		for i := range want {
			if im.Imported[i] != want[i] {
				t.Errorf("import %q names = %v, want %v", from, im.Imported, want)
				return
			}
		}
	}
	checkNames("./config", "apiKey", "other") // `as` aliases resolve to the target name
	checkNames("./default", "default")
	checkNames("./auth", "token") // `{token: t}` keys on the target
	checkNames("./part", "part")
	if !found["./cfg"].Star {
		t.Errorf("./cfg should be a namespace import: %+v", found["./cfg"])
	}
	if !found["./mod"].Whole {
		t.Errorf("./mod should be a whole-module require: %+v", found["./mod"])
	}
}

func TestResolveModuleBindings(t *testing.T) {
	exports := map[string][]ModuleExport{
		"https://app.example.com/src/config.ts": {{Name: "apiKey"}, {Name: "default"}},
		"https://app.example.com/src/auth.js":   {{Name: "token"}},
	}
	imports := map[string][]ModuleImport{
		"https://app.example.com/src/app.ts": {
			{From: "./config", Imported: []string{"apiKey"}},
			{From: "./auth", Whole: true},
			{From: "react", Imported: []string{"useState"}},
			{From: "https://other.example.net/x", Imported: []string{"a"}},
		},
	}
	got := ResolveModuleBindings(exports, imports)
	if len(got) != 2 {
		t.Fatalf("got %d bindings, want 2: %+v", len(got), got)
	}
	want := map[string]bool{
		"https://app.example.com/src/config.ts|apiKey|https://app.example.com/src/app.ts": true,
		"https://app.example.com/src/auth.js|token|https://app.example.com/src/app.ts":    true,
	}
	for _, b := range got {
		key := b.SourceURL + "|" + b.ExportedSymbol + "|" + b.RefURL
		if !want[key] {
			t.Errorf("unexpected binding %+v", b)
		}
	}
}
