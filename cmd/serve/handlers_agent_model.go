package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"jsscan/internal/pimodel"
)

// ── The model switch ────────────────────────────────────────────────────────
//
// The agent that drives the harness runs on a model the operator picks. The
// choice is a privacy decision as much as a quality one: the harness feeds the
// agent verbatim credentials and the target's own responses, so a local
// provider keeps them on the machine and a remote one does not.
//
// The switch writes the Pi agent's own files (settings.json, models.json,
// auth.json) and, when the dashboard supervises a session, restarts it so the
// new model is the one that runs. The response says plainly whether the
// current choice keeps the data local, because "which model" should never be
// a setting the operator cannot see the consequence of.

// handleGetAgentModel reports the current provider and model, the providers on
// offer, and — on request — the model list of the chosen provider.
func (s *server) handleGetAgentModel(w http.ResponseWriter, r *http.Request) {
	dir, err := pimodel.Dir()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	selection, err := pimodel.Current(dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	payload := map[string]any{
		"scan_id":   "",
		"selection": selection,
	}
	if r.URL.Query().Get("models") == "1" {
		provider := r.URL.Query().Get("provider")
		if provider == "" {
			provider = selection.Provider
		}
		models, merr := pimodel.ListModels(dir, provider, "")
		if merr != nil {
			payload["models_error"] = merr.Error()
		} else {
			payload["models"] = models
			payload["models_provider"] = provider
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

// handleSetAgentModel switches the agent's provider and model.
//
// The key is optional: a provider that already has a stored key needs none.
func (s *server) handleSetAgentModel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Provider string `json:"provider"`
		Model    string `json:"model"`
		APIKey   string `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	body.Provider = strings.TrimSpace(body.Provider)
	body.Model = strings.TrimSpace(body.Model)
	dir, err := pimodel.Dir()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if err := pimodel.Apply(dir, body.Provider, body.Model, strings.TrimSpace(body.APIKey)); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	// The supervised session holds its model from the moment it starts, so a
	// switch only takes effect on a new session. Restart it when one is ours.
	restarted := false
	if s.pi != nil {
		restarted = s.pi.restartWithModel(body.Provider + "/" + body.Model)
	}
	selection, err := pimodel.Current(dir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"selection": selection,
		"restarted": restarted,
		"message":   selection.Message,
		"local":     selection.Local,
	})
}
