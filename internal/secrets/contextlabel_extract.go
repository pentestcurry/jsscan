package secrets

// The label rule lives here, with the other detectors, because the type it
// produces is a detector type: it needs a bench row, a validator and a stated
// verifier status like any other.

// HighEntropyType is the unnamed high-entropy family — the noise the label
// rule promotes when the source says what the value is.
const HighEntropyType = "high_entropy_string"

// LabelledCredentialType is the type a value gets when the source names it as a
// credential and the value's own shape agrees.
const LabelledCredentialType = "labelled_credential"

// ExtractSecretsWithLabels reads a body and, where the caller knows the name
// the source binds a value to, promotes the unnamed strings that name calls
// credentials.
//
// The name is evidence, not a verdict: the value has to pass the same shape
// gate every other value passes ✓, so a placeholder under a credential-shaped
// name is still not reported ✓. The promotion only touches the unnamed
// family ✓ — a value a provider's own rule claimed keeps its type ✓.
func ExtractSecretsWithLabels(js []byte, sourceURL string, labels map[string]string) []Secret {
	found := extractSecrets(js, sourceURL, false)
	if len(labels) == 0 {
		return found
	}
	for i := range found {
		label, ok := labels[found[i].Value]
		if !ok || label == "" {
			continue
		}
		switch found[i].Type {
		case HighEntropyType:
			// The source names it a credential and the value's shape agrees:
			// a finding, not noise.
			if !ContextLabel(label, found[i].Value) {
				continue
			}
			found[i].Type = LabelledCredentialType
			found[i].Severity = "medium"
			found[i].Description = "Credential-named value (the source's binding name says so)"
			found[i].Label = label
		case "credential_context_string":
			// The byte-window detector claimed it because a credential word
			// happened to sit nearby. The source names it something else, and
			// that is a fact: it goes back to being an unnamed string.
			if contextLabelSaysCredential(label) {
				continue
			}
			found[i].Type = HighEntropyType
			found[i].Severity = "low"
			found[i].Description = "Unnamed high-entropy string (the source names it something else)"
			found[i].Label = label
		}
	}
	return found
}
