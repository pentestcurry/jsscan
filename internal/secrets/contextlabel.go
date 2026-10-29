package secrets

import (
	"strings"
	"unicode"
)

// The label rule: a value whose *binding name* says it is a credential.
//
// The byte-window detector guesses from the characters around a value. This one
// reads the name the source gives it — `apiKey`, `clientSecret`,
// `refreshToken` — which is a fact about the value rather than a coincidence
// near it. The name is still evidence and not a verdict: the value's own
// shape has to pass the same gate the window detector's does, so a
// placeholder under a credential-shaped name is still not reported.

// contextLabelWords are the binding names that say a value is a credential on
// their own.
//
// A bare "key" is deliberately not among them. In a translation bundle "key"
// names a translation, and a value bound to one is data — the same trap the
// measurement found, where a label of "key" appeared twenty-four times in an
// i18n bundle.
var contextLabelWords = map[string]bool{
	"secret":      true,
	"token":       true,
	"password":    true,
	"passwd":      true,
	"passphrase":  true,
	"credential":  true,
	"credentials": true,
}

// contextLabelCompounds are the binding names that say a value is a credential
// only in combination: "apiKey" says it, "notAKey" does not.
var contextLabelCompounds = []string{
	"apikey",
	"apisecret",
	"secretkey",
	"masterkey",
	"accesskey",
	"privatekey",
	"signingkey",
	"encryptionkey",
	"clientsecret",
	"authtoken",
	"accesstoken",
	"refreshtoken",
	"sessiontoken",
	"idtoken",
	"bearertoken",
}

// ContextLabel reports whether a value's binding name says it is a credential
// and the value itself is worth reporting.
//
// The name is split on its own separators and on camel-case humps, so
// "stripeSecret" yields "stripe" and "secret" while "secretary" stays one
// word. The credential word has to be the *last* word — "passwordPolicy" names
// a policy, not a password — or the joined name has to end with a compound,
// so "apiKey" matches and "notAKey" and "secretKeyRotated" do not.
func ContextLabel(label, value string) bool {
	if label == "" || value == "" {
		return false
	}
	if !contextLabelSaysCredential(label) {
		return false
	}
	// The same gate the window detector's values pass: a placeholder, a
	// percent-encoded label, a digit run, an identifier-shaped value or a
	// common word is not a credential whatever the name says.
	return validContextValue(value)
}

// contextLabelSaysCredential reports whether a binding name names a
// credential.
func contextLabelSaysCredential(label string) bool {
	words := labelWords(label)
	if len(words) == 0 {
		return false
	}
	if contextLabelWords[words[len(words)-1]] {
		return true
	}
	joined := strings.Join(words, "")
	for _, compound := range contextLabelCompounds {
		if strings.HasSuffix(joined, compound) {
			return true
		}
	}
	return false
}

// labelWords splits a binding name into its words: on its own separators and
// on camel-case humps. "stripeSecret" gives stripe, secret; "api-key" gives
// api, key; "secretary" stays one word.
func labelWords(label string) []string {
	var words []string
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			words = append(words, strings.ToLower(current.String()))
			current.Reset()
		}
	}
	runes := []rune(label)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ' || r == '/':
			flush()
		case unicode.IsUpper(r) && i > 0:
			previous := runes[i-1]
			next := rune(0)
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			// A hump starts a new word: "stripeSecret", "APIKey" (an acronym
			// run is one word), "keySecret".
			if unicode.IsLower(previous) || unicode.IsDigit(previous) ||
				(unicode.IsUpper(previous) && unicode.IsLower(next)) {
				flush()
			}
			current.WriteRune(r)
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return words
}
