// Package pimodel reads and writes the Pi agent's model configuration.
//
// The agent that drives the harness runs on a model the operator chooses, and
// the choice has two halves: which provider serves it, and which model. That
// choice lives in the Pi agent's own files:
//
//	~/.pi/agent/settings.json   defaultProvider, defaultModel
//	~/.pi/agent/models.json     the provider entries (endpoint, wire, models)
//	~/.pi/agent/auth.json       the stored API keys (mode 0600)
//
// This package is the only thing that writes them, so the three files cannot
// drift apart, and the write is atomic: a half-written config would leave the
// agent with no model at all.
//
// The switch matters for one reason above the others: a local provider keeps
// the tool results on the machine, and a remote one does not. The harness
// reads verbatim credentials and the target's own responses, so which
// provider is live is a privacy decision, and the dashboard says so plainly
// rather than letting it be a silent setting.
package pimodel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Provider is one selectable model provider.
type Provider struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// BaseURL is the API root, empty for a provider Pi already knows.
	BaseURL string `json:"base_url,omitempty"`
	// Local is true when nothing leaves the machine: no key, no traffic.
	Local bool `json:"local"`
	// Keyed is true when the provider needs an API key.
	Keyed bool `json:"keyed"`
	// Note says what choosing this provider means.
	Note string `json:"note,omitempty"`
	// BuiltIn is true when Pi already knows the provider, so the dashboard
	// only has to supply a key and a model.
	BuiltIn bool `json:"built_in"`
}

// Model is one model a provider offers.
type Model struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Free marks a model the provider bills nothing for.
	Free bool `json:"free,omitempty"`
	// SizeMB is the on-disk size, for a local model.
	SizeMB int64 `json:"size_mb,omitempty"`
	// Details is free text for the operator (quantization, parameter count).
	Details string `json:"details,omitempty"`
}

// Selection is the harness's current model choice.
type Selection struct {
	Provider  string     `json:"provider"`
	Model     string     `json:"model"`
	Local     bool       `json:"local"`
	Keyed     bool       `json:"keyed"`
	HasKey    bool       `json:"has_key"`
	Providers []Provider `json:"providers"`
	// Message explains the consequence of the current choice.
	Message string `json:"message,omitempty"`
}

// providers are the three the operator can switch between.
//
// ollama is local: the model's weights and the scan evidence stay on this
// machine. openrouter and commandcode are remote, and remote means the tool
// results — which include verbatim credentials — travel to that provider.
var providers = []Provider{
	{
		ID: "ollama", Name: "Ollama (local)", Local: true, BuiltIn: true,
		Note: "Runs on this machine. Nothing leaves it: the model, the scan evidence and the credentials all stay here.",
	},
	{
		ID: "openrouter", Name: "OpenRouter", BaseURL: "https://openrouter.ai/api/v1",
		Keyed: true, BuiltIn: true,
		Note: "Remote. Tool results — including verbatim credentials — go to OpenRouter. Its :free models cost nothing.",
	},
	{
		ID: "commandcode", Name: "Command Code Provider API", BaseURL: "https://api.commandcode.ai/provider/v1",
		Keyed: true,
		Note:  "Remote. Tool results — including verbatim credentials — go to the Command Code Provider API. Set CMD_ZDR=1 for zero-data-retention upstream routing.",
	},
}

// Providers returns the selectable providers.
func Providers() []Provider {
	out := make([]Provider, len(providers))
	copy(out, providers)
	return out
}

// providerByID finds a provider.
func providerByID(id string) (Provider, bool) {
	for _, p := range providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// Dir returns the Pi agent's directory: $PI_AGENT_DIR, else ~/.pi/agent.
func Dir() (string, error) {
	if d := strings.TrimSpace(os.Getenv("PI_AGENT_DIR")); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home directory: %w", err)
	}
	return filepath.Join(home, ".pi", "agent"), nil
}

// ── the Pi agent's files ────────────────────────────────────────────────────

type piSettings struct {
	DefaultProvider string `json:"defaultProvider,omitempty"`
	DefaultModel    string `json:"defaultModel,omitempty"`
	LastChangelog   string `json:"lastChangelogVersion,omitempty"`
}

type piModels struct {
	Schema    string                     `json:"$schema,omitempty"`
	Providers map[string]piProviderEntry `json:"providers"`
}

type piProviderEntry struct {
	Name    string         `json:"name,omitempty"`
	BaseURL string         `json:"baseUrl,omitempty"`
	APIKey  string         `json:"apiKey,omitempty"`
	API     string         `json:"api,omitempty"`
	Models  []piModel      `json:"models,omitempty"`
	Extra   map[string]any `json:"-"`
}

type piModel struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

func readJSON(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// writeJSONAtomic writes a file through a temporary sibling and renames it,
// so a crash never leaves a half-written config behind.
func writeJSONAtomic(path string, value any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ── reading the current selection ───────────────────────────────────────────

// Current reads the operator's current provider and model.
func Current(dir string) (Selection, error) {
	sel := Selection{Providers: Providers()}
	var settings piSettings
	if err := readJSON(filepath.Join(dir, "settings.json"), &settings); err == nil {
		sel.Provider = settings.DefaultProvider
		sel.Model = settings.DefaultModel
	}
	if p, ok := providerByID(sel.Provider); ok {
		sel.Local = p.Local
		sel.Keyed = p.Keyed
		sel.Message = p.Note
	}
	sel.HasKey = hasKey(dir, sel.Provider)
	return sel, nil
}

// hasKey reports whether a key is stored for a provider.
func hasKey(dir, provider string) bool {
	return Key(dir, provider) != ""
}

// credential is one auth.json entry.
//
// Pi's own format is {"type":"api_key","key":"…"} — the operator's opencode
// entry has the same shape. The "apiKey" spelling is accepted too, because a
// credential written under the wrong name is silently ignored, and a
// credential that looks stored but is not is worse than one that is missing.
type credential struct {
	Type   string `json:"type,omitempty"`
	Key    string `json:"key,omitempty"`
	APIKey string `json:"apiKey,omitempty"`
}

// secret returns the key the credential holds.
func (c credential) secret() string {
	if c.Key != "" {
		return c.Key
	}
	return c.APIKey
}

// Key returns the stored key for a provider, if any.
func Key(dir, provider string) string {
	if provider == "" {
		return ""
	}
	var auth map[string]credential
	if err := readJSON(filepath.Join(dir, "auth.json"), &auth); err != nil {
		return ""
	}
	return auth[provider].secret()
}

// ── applying a selection ────────────────────────────────────────────────────

// Apply writes the provider, the model and (optionally) the API key.
//
// The key goes to auth.json at mode 0600, never into models.json: that file
// is world-readable and holds no secrets.
func Apply(dir, provider, model, apiKey string) error {
	p, ok := providerByID(provider)
	if !ok {
		return fmt.Errorf("unknown provider %q", provider)
	}
	if model == "" {
		return fmt.Errorf("a model id is required")
	}
	if p.Keyed && apiKey == "" && !hasKey(dir, provider) {
		return fmt.Errorf("%s needs an API key", p.Name)
	}

	// settings.json — the provider and the model Pi starts with.
	var settings piSettings
	if err := readJSON(filepath.Join(dir, "settings.json"), &settings); err != nil {
		settings = piSettings{}
	}
	settings.DefaultProvider = provider
	settings.DefaultModel = model
	if err := writeJSONAtomic(filepath.Join(dir, "settings.json"), settings, 0o644); err != nil {
		return err
	}

	// models.json — the provider entry, when Pi does not already know it.
	//
	// A local provider needs an explicit entry: Pi's built-in ollama points
	// at localhost, which inside WSL is WSL, not the Windows host that
	// serves the models.
	if p.BaseURL != "" && !p.BuiltIn {
		var models piModels
		if err := readJSON(filepath.Join(dir, "models.json"), &models); err != nil {
			models = piModels{Schema: "https://pi.dev/schemas/models.schema.json", Providers: map[string]piProviderEntry{}}
		}
		if models.Providers == nil {
			models.Providers = map[string]piProviderEntry{}
		}
		entry := models.Providers[provider]
		entry.Name = p.Name
		entry.BaseURL = p.BaseURL
		entry.API = "openai-completions"
		entry.APIKey = "$" + EnvVarFor(provider)
		models.Providers[provider] = entry
		if err := writeJSONAtomic(filepath.Join(dir, "models.json"), models, 0o644); err != nil {
			return err
		}
	}

	// auth.json — the key, at 0600.
	if apiKey != "" {
		var auth map[string]json.RawMessage
		if err := readJSON(filepath.Join(dir, "auth.json"), &auth); err != nil {
			auth = map[string]json.RawMessage{}
		}
		auth[provider] = json.RawMessage(`{"apiKey":` + quote(apiKey) + `}`)
		if err := writeJSONAtomic(filepath.Join(dir, "auth.json"), auth, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// EnvVarFor is the environment variable Pi reads a provider's key from. The
// key is written to auth.json, but models.json points at the variable so a
// key can also be supplied by the environment instead — and so the
// world-readable file never carries the secret.
func EnvVarFor(provider string) string {
	switch provider {
	case "openrouter":
		return "OPENROUTER_API_KEY"
	case "commandcode":
		return "COMMANDCODE_API_KEY"
	default:
		return strings.ToUpper(provider) + "_API_KEY"
	}
}

func quote(s string) string {
	raw, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(raw)
}

// ── the provider model lists ────────────────────────────────────────────────

// ListModels asks a provider which models it offers.
//
// A local provider is asked over the loopback (through the Windows host when
// the server runs in WSL); a remote one is asked with the operator's key.
func ListModels(dir, provider, apiKey string) ([]Model, error) {
	p, ok := providerByID(provider)
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", provider)
	}
	switch provider {
	case "ollama":
		return listOllamaModels()
	case "openrouter":
		if apiKey == "" {
			apiKey = Key(dir, provider)
		}
		return listHTTPModels(p.BaseURL+"/models", apiKey, "openrouter")
	case "commandcode":
		if apiKey == "" {
			apiKey = Key(dir, provider)
		}
		return listHTTPModels(p.BaseURL+"/models", apiKey, "commandcode")
	}
	return nil, fmt.Errorf("unknown provider %q", provider)
}

// listOllamaModels asks the local ollama for its pulls.
//
// Inside WSL the models are served by the Windows host, so the usual
// localhost is the wrong address: the host is found the way the harness's
// discovery helper finds it — the recorded address first, then the loopback,
// the nameserver and the default gateway.
func listOllamaModels() ([]Model, error) {
	host, err := findOllamaHost()
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get("http://" + host + ":11434/api/tags")
	if err != nil {
		return nil, fmt.Errorf("ollama at %s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama at %s returned %d", host, resp.StatusCode)
	}
	var payload struct {
		Models []struct {
			Name    string `json:"name"`
			Size    int64  `json:"size"`
			Details struct {
				ParameterSize string `json:"parameter_size"`
				Quantization  string `json:"quantization_level"`
			} `json:"details"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(payload.Models))
	for _, m := range payload.Models {
		out = append(out, Model{
			ID:      m.Name,
			Name:    m.Name,
			SizeMB:  m.Size / (1024 * 1024),
			Details: strings.TrimSpace(m.Details.ParameterSize + " " + m.Details.Quantization),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// listHTTPModels asks an OpenAI-compatible provider for its model list.
func listHTTPModels(url, apiKey, provider string) ([]Model, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", provider, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %d for the model list", provider, resp.StatusCode)
	}
	var payload struct {
		Data []struct {
			ID         string         `json:"id"`
			Name       string         `json:"name"`
			ContextLen int64          `json:"context_length"`
			Pricing    map[string]any `json:"pricing"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	out := make([]Model, 0, len(payload.Data))
	for _, m := range payload.Data {
		free := false
		if prompt, ok := m.Pricing["prompt"].(string); ok && prompt == "0" {
			free = true
		}
		if prompt, ok := m.Pricing["prompt"].(float64); ok && prompt == 0 {
			free = true
		}
		out = append(out, Model{ID: m.ID, Name: m.Name, Free: free})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
