//go:build cgo

// Command labeler measures what an AST labelling pass would find in a
// JavaScript bundle: for every high-entropy string that could *be* a
// credential, the name it is bound to.
//
// It is a research measurement, not part of the scanner. The result is
// recorded in research/08-ast-context.md.
//
// Usage:
//
//	cd research/tools/labeler && go build -o /tmp/labeler .
//	/tmp/labeler /path/to/bundle.js ...
//
// The jsluice dependency needs cgo; without it the !cgo stub explains itself.
package main

import (
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/BishopFox/jsluice"
)

var credentialish = []string{
	"key", "keys", "token", "tokens", "secret", "secrets", "password", "passwd",
	"passphrase", "credential", "credentials", "auth", "apikey", "api_key",
	"clientsecret", "client_secret", "privatekey", "private_key", "signingkey",
	"accesskey", "access_key", "session", "cookie", "signature", "salt",
}

var notCredentialish = []string{
	"hash", "checksum", "digest", "uuid", "guid", "version", "build", "id",
	"name", "title", "label", "path", "url", "route", "template", "class",
	"style", "icon", "text", "message", "placeholder", "aria", "data", "prop",
	"query", "selector", "transform", "error", "reason", "fingerprint", "cert",
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]float64{}
	for _, r := range s {
		freq[r]++
	}
	n := float64(len([]rune(s)))
	e := 0.0
	for _, c := range freq {
		p := c / n
		e -= p * math.Log2(p)
	}
	return e
}

func credentialLabel(name string) bool {
	l := strings.ToLower(name)
	for _, k := range credentialish {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

func nonCredentialLabel(name string) bool {
	l := strings.ToLower(name)
	for _, k := range notCredentialish {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// candidate: a string that could plausibly BE a credential — long enough, no
// spaces, and drawn from the character set a token uses.
func candidate(s string) bool {
	if len(s) < 20 || len(s) > 200 {
		return false
	}
	alnum := 0
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			alnum++
			continue
		}
		if r == '-' || r == '_' || r == '.' || r == '/' || r == '+' || r == '=' || r == '~' {
			continue
		}
		return false
	}
	return float64(alnum)/float64(len(s)) > 0.8
}

// labelOf walks up from a string literal to the name it is bound to:
// a variable declarator's name, a property's key, or an assignment's left.
func labelOf(n *jsluice.Node) string {
	for depth := 0; depth < 6 && n != nil; depth++ {
		p := n.Parent()
		if p == nil {
			return ""
		}
		switch p.Type() {
		case "variable_declarator":
			if c := p.ChildByFieldName("name"); c != nil {
				return c.Content()
			}
		case "pair":
			if c := p.ChildByFieldName("key"); c != nil {
				return c.Content()
			}
		case "assignment_expression":
			if c := p.ChildByFieldName("left"); c != nil {
				return c.Content()
			}
		case "property":
			if c := p.ChildByFieldName("key"); c != nil {
				return c.Content()
			}
		case "member_expression":
			if c := p.ChildByFieldName("property"); c != nil {
				return c.Content()
			}
		}
		n = p
	}
	return ""
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: labeler <file.js>...")
		os.Exit(2)
	}
	var total, cands, candLabelled, cred, nonCred int
	labels := map[string]int{}
	for _, path := range os.Args[1:] {
		body, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		a := jsluice.NewAnalyzer(body)
		a.Query("(string) @s", func(n *jsluice.Node) {
			v := n.RawString()
			if entropy(v) < 3.2 {
				return
			}
			total++
			if !candidate(v) {
				return
			}
			cands++
			lbl := labelOf(n)
			if lbl == "" {
				return
			}
			candLabelled++
			labels[lbl]++
			if credentialLabel(lbl) {
				cred++
			} else if nonCredentialLabel(lbl) {
				nonCred++
			}
		})
	}
	fmt.Printf("files                        : %d\n", len(os.Args)-1)
	fmt.Printf("high-entropy strings (e>=3.2) : %d\n", total)
	fmt.Printf("credential-shaped candidates : %d\n", cands)
	fmt.Printf("  with a label               : %d\n", candLabelled)
	fmt.Printf("  label says credential      : %d\n", cred)
	fmt.Printf("  label says NOT credential  : %d\n", nonCred)
	fmt.Printf("  unlabelled (minified)       : %d\n", cands-candLabelled)

	type kv struct {
		k string
		v int
	}
	var list []kv
	for k, v := range labels {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v })
	fmt.Println("\nlabels (C = credential-shaped, n = explicitly not):")
	for i, e := range list {
		if i >= 25 {
			break
		}
		mark := " "
		if credentialLabel(e.k) {
			mark = "C"
		} else if nonCredentialLabel(e.k) {
			mark = "n"
		}
		fmt.Printf("  [%s] %4d  %s\n", mark, e.v, e.k)
	}
}
