package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"jsscan/internal/harnesspolicy"
	"jsscan/internal/vdp"
)

// The harness policy pen: the dashboard drafts from the stored authorisation
// record (GET) and the operator approves (POST). The Pi extension's write
// fence exists so the model can never write the policy file itself — these
// handlers are the operator's side of that fence, nothing more. Generating a
// draft touches nothing; approving validates the text and atomically writes
// the configured path.

// handlePolicyProposal builds a reviewable policy draft for a domain. It is
// read-only: the draft lives in the response until the operator approves it.
func (s *server) handlePolicyProposal(w http.ResponseWriter, r *http.Request) {
	domain := vdp.NormalizeDomain(r.URL.Query().Get("domain"))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty domain"})
		return
	}
	rec := s.storedVDPRecord(domain)
	prop := harnesspolicy.Build(domain, rec, s.estateScanCount(domain))
	hasCurrent := false
	if _, err := os.Stat(s.policyPath); err == nil {
		hasCurrent = true
	}
	entries := prop.Entries
	if entries == nil {
		entries = []harnesspolicy.Entry{}
	}
	notes := prop.Notes
	if notes == nil {
		notes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":      domain,
		"policy_path": s.policyPath,
		"has_record":  rec != nil,
		"has_current": hasCurrent,
		"proposal":    prop.Text,
		"entries":     entries,
		"notes":       notes,
	})
}

// handlePolicyApprove validates the (possibly operator-edited) draft and
// writes it to the policy path. The previous file, if any, is kept as .prev.
// Approval does not load the policy anywhere: /jsscan-policy in Pi remains the
// explicit gate-open moment.
func (s *server) handlePolicyApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Text   string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body: " + err.Error()})
		return
	}
	if err := harnesspolicy.Validate(req.Text); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Domain != "" {
		if want := vdp.NormalizeDomain(req.Domain); want != "" {
			if got := harnesspolicy.Domain(req.Text); got != "" && !strings.EqualFold(got, want) {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": "the policy's domain " + got + " does not match the request domain " + want,
				})
				return
			}
		}
	}
	backup, err := harnesspolicy.Write(s.policyPath, req.Text)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sum := sha256.Sum256([]byte(req.Text))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"path":   s.policyPath,
		"bytes":  len(req.Text),
		"sha256": hex.EncodeToString(sum[:]),
		"backup": backup,
	})
}

// storedVDPRecord loads the stored authorisation record for a domain, or nil
// when none was discovered yet (a nil record is a fact the draft reports, not
// an error).
func (s *server) storedVDPRecord(domain string) *vdp.Record {
	body, _, _, found, err := s.store.GetVDPRecord(domain)
	if err != nil || !found {
		return nil
	}
	var rec vdp.Record
	if json.Unmarshal(body, &rec) != nil {
		return nil
	}
	return &rec
}

// estateScanCount counts stored scans for the domain (context line for the
// draft; ListScans is the cheap history query, capped at 200 rows).
func (s *server) estateScanCount(domain string) int {
	list, err := s.store.ListScans()
	if err != nil {
		return 0
	}
	n := 0
	for _, sc := range list {
		if strings.EqualFold(sc.Domain, domain) {
			n++
		}
	}
	return n
}
