package pimodel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeFile(t *testing.T, dir, name string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The selection is read from the Pi agent's own files.
func TestCurrentReadsTheSelection(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "settings.json", map[string]any{
		"defaultProvider": "ollama",
		"defaultModel":    "oamazonasgabriel/qwen3.5-4b:q3_k_s-8gbGPU",
	})
	sel, err := Current(dir)
	if err != nil {
		t.Fatal(err)
	}
	if sel.Provider != "ollama" {
		t.Errorf("provider = %q, want ollama", sel.Provider)
	}
	if sel.Model != "oamazonasgabriel/qwen3.5-4b:q3_k_s-8gbGPU" {
		t.Errorf("model = %q", sel.Model)
	}
	if !sel.Local {
		t.Error("ollama must be reported as local: nothing leaves the machine")
	}
	if sel.HasKey {
		t.Error("ollama needs no key")
	}
}

// A remote provider is never reported as local, and says so.
func TestCurrentReportsARemoteProvider(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "settings.json", map[string]any{
		"defaultProvider": "openrouter",
		"defaultModel":    "meta-llama/llama-3.3-70b-instruct:free",
	})
	writeFile(t, dir, "auth.json", map[string]any{
		"openrouter": map[string]any{"apiKey": "sk-or-test"},
	})
	sel, err := Current(dir)
	if err != nil {
		t.Fatal(err)
	}
	if sel.Local {
		t.Error("openrouter must not be reported as local")
	}
	if !sel.HasKey {
		t.Error("the stored key was not found")
	}
	if sel.Message == "" {
		t.Error("a remote provider must carry a message about what it means")
	}
}

// Applying a selection writes the three files, and the key never lands in
// models.json — that file is world-readable.
func TestApplyWritesTheThreeFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "settings.json", map[string]any{"defaultProvider": "ollama", "defaultModel": "old"})
	writeFile(t, dir, "models.json", map[string]any{
		"$schema":   "https://pi.dev/schemas/models.schema.json",
		"providers": map[string]any{},
	})
	if err := Apply(dir, "commandcode", "claude-sonnet-5-5", "cc-secret-key"); err != nil {
		t.Fatal(err)
	}

	var settings map[string]any
	raw, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	if settings["defaultProvider"] != "commandcode" {
		t.Errorf("defaultProvider = %v, want commandcode", settings["defaultProvider"])
	}
	if settings["defaultModel"] != "claude-sonnet-5-5" {
		t.Errorf("defaultModel = %v", settings["defaultModel"])
	}

	var models map[string]any
	raw, err = os.ReadFile(filepath.Join(dir, "models.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &models); err != nil {
		t.Fatal(err)
	}
	if string(raw) != "" && contains(string(raw), "cc-secret-key") {
		t.Error("the API key was written into models.json, which is world-readable")
	}
	providers, _ := models["providers"].(map[string]any)
	entry, ok := providers["commandcode"].(map[string]any)
	if !ok {
		t.Fatalf("the commandcode provider entry is missing: %v", providers)
	}
	if entry["baseUrl"] != "https://api.commandcode.ai/provider/v1" {
		t.Errorf("baseUrl = %v", entry["baseUrl"])
	}

	// The key lives in auth.json, at 0600.
	//
	// Windows cannot express that: Go emulates the permission bits with a
	// read-only flag, so the mode is only meaningful on the platform the
	// dashboard actually runs on (WSL, Linux).
	authPath := filepath.Join(dir, "auth.json")
	info, err := os.Stat(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("auth.json mode = %v, want 0600", info.Mode().Perm())
	}
	if got := Key(dir, "commandcode"); got != "cc-secret-key" {
		t.Errorf("the stored key = %q", got)
	}
}

// A keyed provider with no key and none stored is refused: the agent would
// start with no model.
func TestApplyRefusesAKeyedProviderWithoutAKey(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "settings.json", map[string]any{})
	if err := Apply(dir, "openrouter", "some/model", ""); err == nil {
		t.Fatal("expected an error for a keyed provider with no key")
	}
}

// An unknown provider is refused rather than written.
func TestApplyRefusesAnUnknownProvider(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "settings.json", map[string]any{})
	if err := Apply(dir, "nope", "model", ""); err == nil {
		t.Fatal("expected an error for an unknown provider")
	}
}

// The local provider keeps its entry: Pi's built-in ollama points at
// localhost, which inside WSL is WSL.
func TestApplyKeepsTheLocalProviderEntry(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "settings.json", map[string]any{})
	writeFile(t, dir, "models.json", map[string]any{
		"providers": map[string]any{
			"ollama": map[string]any{
				"baseUrl": "http://172.25.208.1:11434/v1",
				"api":     "openai-completions",
				"apiKey":  "ollama",
				"models":  []any{map[string]any{"id": "oamazonasgabriel/qwen3.5-4b:q3_k_s-8gbGPU"}},
			},
		},
	})
	if err := Apply(dir, "ollama", "oamazonasgabriel/qwen3.5-4b:q3_k_s-8gbGPU", ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "models.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(raw), "172.25.208.1") {
		t.Error("the local provider's endpoint was lost — Pi's built-in ollama points at the wrong host inside WSL")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
