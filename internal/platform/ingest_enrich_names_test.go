package platform

import (
	"testing"
)

func TestEnrichSecretRowWithNamesLabelsMinifiedSecret(t *testing.T) {
	names := map[string]struct{}{
		"apiKey":      {},
		"accessToken": {},
		"debugFlag":   {},
	}
	row := &SecretRow{
		Type:    "generic_api_key",
		Value:   "sk-abc123xyz456def789",
		Context: `var apiKey="sk-abc123xyz456def789";`,
	}
	EnrichSecretRowWithNames(row, names)
	if row.SymbolPath != "apiKey" {
		t.Errorf("want SymbolPath=apiKey, got %q", row.SymbolPath)
	}
}

func TestEnrichSecretRowWithNamesNoMatchLeavesPathEmpty(t *testing.T) {
	names := map[string]struct{}{
		"someOtherName": {},
	}
	row := &SecretRow{
		Type:    "generic_api_key",
		Value:   "sk-abc123xyz456def789",
		Context: `var x="sk-abc123xyz456def789";`,
	}
	EnrichSecretRowWithNames(row, names)
	if row.SymbolPath != "" {
		t.Errorf("want empty SymbolPath, got %q", row.SymbolPath)
	}
}

func TestEnrichSecretRowWithNamesEmptySetIsNoop(t *testing.T) {
	row := &SecretRow{
		Type:    "generic_api_key",
		Value:   "sk-abc123xyz456def789",
		Context: `var apiKey="sk-abc123xyz456def789";`,
	}
	EnrichSecretRowWithNames(row, nil)
	// Should not panic, SymbolPath stays empty.
	if row.SymbolPath != "" {
		t.Errorf("want empty SymbolPath, got %q", row.SymbolPath)
	}
}
