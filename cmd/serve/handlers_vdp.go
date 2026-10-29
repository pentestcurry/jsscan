package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"jsscan/internal/platform"
	"jsscan/internal/vdp"
)

// The authorisation layer: what a domain's operator publishes about how it
// wants to be tested. The record is discovery evidence (security.txt, scope
// dumps, disclose.io, own-site probe) stored verbatim by the vdp package; the
// agent reads it through jsscan_vdp, a human reads it in the dashboard.

// handleVDPList lists the domains with a stored authorisation record.
func (s *server) handleVDPList(w http.ResponseWriter, r *http.Request) {
	recs, err := s.store.ListVDPRecords()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if recs == nil {
		recs = []platform.VDPRecordSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": recs})
}

// handleVDPGet serves the stored authorisation record for a domain. A lookup
// runs when nothing is stored or ?refresh=1 is given; the result is stored so
// the next read is local. A GET is safe here: a lookup only reads public
// policy pages (bounded) and writes the discovery record itself — no target
// state is touched.
func (s *server) handleVDPGet(w http.ResponseWriter, r *http.Request) {
	domain := vdp.NormalizeDomain(r.PathValue("domain"))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty domain"})
		return
	}
	if r.URL.Query().Get("refresh") != "1" {
		body, verdict, fetchedAt, found, err := s.store.GetVDPRecord(domain)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if found {
			writeVDPPayload(w, domain, verdict, fetchedAt, "stored", body)
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	rec := vdp.Lookup(ctx, domain, vdp.LookupOptions{
		HTTP:     s.vdpHTTP,
		DumpsDir: s.vdpDir,
		Probe:    true,
	})
	body, err := json.Marshal(rec)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := s.store.SaveVDPRecord(domain, rec.Verdict(), rec.FetchedAt, body); err != nil {
		log.Printf("save vdp record %s: %v", domain, err)
	}
	writeVDPPayload(w, domain, rec.Verdict(), rec.FetchedAt, "live", body)
}

func writeVDPPayload(w http.ResponseWriter, domain, verdict string, fetchedAt time.Time, source string, body []byte) {
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":     domain,
		"verdict":    verdict,
		"fetched_at": fetchedAt,
		"source":     source,
		"record":     json.RawMessage(body),
	})
}
