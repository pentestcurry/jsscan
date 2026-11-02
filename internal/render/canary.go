package render

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// NewCanary returns an inert alphanumeric marker: "jsscan" plus 8 hex chars.
// It is fed to the page, never executed as markup.
func NewCanary() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "jsscan00000000"
	}
	return "jsscan" + hex.EncodeToString(b)
}

// CanaryHit is one occurrence of the canary in a rendered DOM.
type CanaryHit struct {
	// Snippet is 100 bytes either side of the occurrence, trimmed.
	Snippet string
	// Context is a small structural description: text node, attribute <tag>,
	// script body, template, textarea. It says where the data landed; it does
	// not claim execution.
	Context string
}

// FindCanary returns up to 20 occurrences of canary in dom with a bounded
// snippet and its structural context. It never interprets the canary as HTML.
func FindCanary(dom, canary string) []CanaryHit {
	if canary == "" || dom == "" {
		return nil
	}
	var out []CanaryHit
	for off := 0; len(out) < 20; {
		i := strings.Index(dom[off:], canary)
		if i < 0 {
			break
		}
		i += off
		off = i + len(canary)
		start := i - 100
		if start < 0 {
			start = 0
		}
		end := i + len(canary) + 100
		if end > len(dom) {
			end = len(dom)
		}
		out = append(out, CanaryHit{
			Snippet: strings.TrimSpace(dom[start:end]),
			Context: canaryContext(dom, i),
		})
	}
	return out
}

// canaryContext walks back from the occurrence to the nearest tag. If no ">"
// sits between that tag and the hit, the canary is inside the tag (an
// attribute); otherwise it is text inside the last-closed element.
func canaryContext(dom string, idx int) string {
	before := strings.ToLower(dom[:idx])
	// An unclosed container element owns the hit even when a child element is
	// the nearest closed tag: a canary inside <template><p>…</p></template> is
	// in template content, not in a rendered text node.
	for _, el := range []string{"template", "textarea", "script", "style"} {
		if strings.LastIndex(before, "<"+el) > strings.LastIndex(before, "</"+el) {
			switch el {
			case "template":
				return "template content"
			case "textarea":
				return "textarea"
			case "script":
				return "script body"
			default:
				return "style body"
			}
		}
	}
	lastOpen := strings.LastIndex(before, "<")
	lastClose := strings.LastIndex(before, ">")
	if lastOpen > lastClose {
		tag := tagName(before[lastOpen:])
		switch tag {
		case "template":
			return "template"
		case "textarea":
			return "textarea"
		case "":
			return "attribute"
		}
		return "attribute <" + tag + ">"
	}
	if lastClose < 0 {
		return "text node"
	}
	open := strings.LastIndex(before[:lastClose], "<")
	if open < 0 {
		return "text node"
	}
	switch tag := tagName(before[open:]); tag {
	case "script":
		return "script body"
	case "style":
		return "style body"
	case "template":
		return "template content"
	case "textarea":
		return "textarea"
	case "":
		return "text node"
	default:
		return "text node of <" + tag + ">"
	}
}

// tagName reads the element name from a tag fragment such as "<img src=",
// "</div>" or "<script>".
func tagName(fragment string) string {
	fragment = strings.TrimPrefix(fragment, "<")
	fragment = strings.TrimPrefix(fragment, "/")
	fragment = strings.TrimSpace(fragment)
	end := len(fragment)
	for i := 0; i < len(fragment); i++ {
		c := fragment[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '>' || c == '/' {
			end = i
			break
		}
	}
	return fragment[:end]
}
