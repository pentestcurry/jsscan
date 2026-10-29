package secrets

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// A secret that only exists after the bundler has run is invisible to a regex
// over the raw bytes: the value is a concatenation, a list of character codes,
// an escape sequence or a percent-encoded string. These are the decoders that
// recover it.
//
// Every recovered string is scanned by the same patterns as the raw body, with
// the severity capped and the description labelled, so a reader knows the
// value was not sitting in the file as written. The values themselves are
// never masked: the point of the whole exercise is that a reader can copy one
// into a provider's key checker.

const (
	// maxDecodeSteps bounds the literal-folding chain. A fold is done in one
	// pass over the chain, so this only caps how long a chain may be.
	maxDecodeSteps = 8
	// maxDecodedLength caps a recovered string. A decoder that produces a
	// megabyte is not carrying a credential.
	maxDecodedLength = 4096
)

// decodedBlob is one string recovered from a body, with the technique that
// recovered it and the line it came from.
type decodedBlob struct {
	text  string
	label string
	line  int
}

var (
	// "a" + "b" + "c" — a key split across literals so that no single
	// pattern ever sees it whole. The chain is matched whole and the literals
	// are read out of it, because a repeated capture group keeps only the last
	// repetition. The operands are unbounded and the recovered value is length-
	// capped instead: RE2 rejects a repeated group whose body carries a
	// counted repeat, so the bound cannot live inside the repetition.
	foldChainRe = regexp.MustCompile(`(?:"[^"\\\n]*"|'[^'\\\n]*')(?:\s*\+\s*(?:"[^"\\\n]*"|'[^'\\\n]*')){1,7}`)
	stringLitRe = regexp.MustCompile(`"([^"\\\n]{1,200})"|'([^'\\\n]{1,200})'`)

	// String.fromCharCode(105,102,…) — the value as a list of code points.
	charCodeRe = regexp.MustCompile(`String\.fromCharCode\(\s*((?:0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+))*)\s*\)`)

	// A string literal carrying \xNN or \uNNNN escapes.
	escapeRe = regexp.MustCompile(`"[^"\n]*\\[xu][0-9a-fA-F]{2,4}[^"\n]*"|'[^'\n]*\\[xu][0-9a-fA-F]{2,4}[^'\n]*'`)

	// unescape("…") and decodeURIComponent("…") — a percent-encoded value.
	// RE2 caps a repeat count at 1000, so the bound is that.
	percentRe = regexp.MustCompile(`(?:unescape|decodeURIComponent)\(\s*["']([^"'\n]{1,1000})["']\s*\)`)
)

// decodeChunk recovers the strings a chunk hides. The budget is the number
// of recovered strings still allowed for this body; it is decremented by the
// caller as each one is consumed.
func decodeChunk(chunk string, line int, budget int) []decodedBlob {
	if budget <= 0 {
		return nil
	}
	var out []decodedBlob
	add := func(text, label string) {
		if len(out) >= budget || text == "" || len(text) > maxDecodedLength {
			return
		}
		out = append(out, decodedBlob{text: text, label: label, line: line})
	}

	// A value split across literals: "AKIA" + "IOSFODNN7EXAMPLE".
	for _, chain := range foldChainRe.FindAllString(chunk, -1) {
		lits := stringLitRe.FindAllStringSubmatch(chain, -1)
		if len(lits) < 2 {
			continue
		}
		var b strings.Builder
		for _, lit := range lits {
			if lit[1] != "" {
				b.WriteString(lit[1])
			} else {
				b.WriteString(lit[2])
			}
		}
		add(b.String(), "decoded: folded")
	}

	// A value as a list of character codes.
	for _, m := range charCodeRe.FindAllStringSubmatch(chunk, -1) {
		if s := decodeCharCodes(m[1]); s != "" {
			add(s, "decoded: charcode")
		}
	}

	// A value behind \xNN or \uNNNN escapes.
	for _, lit := range escapeRe.FindAllString(chunk, -1) {
		inner := strings.Trim(lit, `"'`)
		if s := decodeEscapes(inner); s != inner {
			add(s, "decoded: escape")
		}
	}

	// A percent-encoded value.
	for _, m := range percentRe.FindAllStringSubmatch(chunk, -1) {
		if s, err := url.PathUnescape(m[1]); err == nil && s != m[1] {
			add(s, "decoded: percent")
		}
	}

	return out
}

// decodeCharCodes turns "105,102,114" into "ifr".
func decodeCharCodes(args string) string {
	var b strings.Builder
	for _, part := range strings.Split(args, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.ParseInt(part, 0, 32)
		if err != nil || n < 0 || n > 0x10FFFF {
			return ""
		}
		b.WriteRune(rune(n))
	}
	return b.String()
}

// decodeEscapes turns the escape sequences in a string literal into the
// characters they stand for. A \xNN escape is one byte, so a multi-byte
// character written as several escapes comes back byte for byte.
func decodeEscapes(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'x':
				if i+3 < len(s) {
					if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
						b.WriteByte(byte(n))
						i += 4
						continue
					}
				}
			case 'u':
				if i+5 < len(s) {
					if n, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
						b.WriteRune(rune(n))
						i += 6
						continue
					}
				}
			case 'n':
				b.WriteByte('\n')
				i += 2
				continue
			case 'r':
				b.WriteByte('\r')
				i += 2
				continue
			case 't':
				b.WriteByte('\t')
				i += 2
				continue
			case '\\':
				b.WriteByte('\\')
				i += 2
				continue
			case '\'':
				b.WriteByte('\'')
				i += 2
				continue
			case '"':
				b.WriteByte('"')
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
