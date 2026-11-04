package platform

import (
	"context"
	"crypto/sha256"
	cryptotls "crypto/tls"
	"encoding/hex"
	"fmt"
	"jsscan/internal/crawl"
	"jsscan/internal/evidence"
	"jsscan/internal/netguard"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (r *Runner) collectArchivedBundles(ctx context.Context, id, domain string, enabled bool, sinks archivedSinks) []URLRow {
	if !enabled || domain == "" || ctx.Err() != nil {
		return nil
	}
	bundles, warnings := evidence.CollectArchivedBundles(ctx, domain, evidence.ArchivedOptions{
		Limit:     200,
		MaxBodies: 25,
		MaxBytes:  8 << 20,
	})
	if len(warnings) > 0 {
		r.persistWarnings(id, warnings...)
	}
	if len(bundles) == 0 {
		return nil
	}
	r.emit(id, "crawling", 5, fmt.Sprintf("archived bundles: %d capture(s) from the public archive", len(bundles)))
	out := make([]URLRow, 0, len(bundles))
	for _, b := range bundles {
		if ctx.Err() != nil {
			break
		}
		row := archivedURLRow(b.Item, b.Body)
		out = append(out, row)
		r.publishJSONL(id, StreamEvent{
			Type:      "url_found",
			Timestamp: time.Now(),
			ScanID:    id,
			Data:      StreamURLFoundData{URLRow: row},
		})

		analysis := crawl.AnalyzeJSBody(b.Item.Original, b.Body, sinks.hosts, true)
		if sinks.secrets != nil && len(analysis.Secrets) > 0 {
			sinks.secrets(b.Item.Original, analysis.Secrets)
		}
		if sinks.params != nil && len(analysis.Params) > 0 {
			sinks.params(b.Item.Original, analysis.Params)
		}
		if sinks.findings != nil && len(analysis.Findings) > 0 {
			sinks.findings(b.Item.Original, analysis.Findings)
		}
		for _, route := range analysis.Routes {
			routeRow := archivedRouteRow(b.Item.Original, route)
			out = append(out, routeRow)
			r.publishJSONL(id, StreamEvent{
				Type:      "url_found",
				Timestamp: time.Now(),
				ScanID:    id,
				Data:      StreamURLFoundData{URLRow: routeRow},
			})
		}
	}
	return out
}

// archivedRouteRow records a route candidate read out of an archived script.
// It is a candidate like any other: unverified, sourced from the script and
// found in it, with the archived script's own URL row saying where it came from.
func archivedRouteRow(script string, route crawl.URLRecord) URLRow {
	return URLRow{
		Host:           route.Host,
		URL:            route.URL,
		Kind:           "route",
		Source:         script,
		FoundIn:        script,
		DiscoveredFrom: "route-candidate",
		Method:         route.Method,
		CandidateType:  route.CandidateType,
		Unverified:     true,
	}
}

// archivedURLRow records an archived capture honestly: the original URL, the
// archive as the discovery source, the mimetype the CDX index stated, and the
// body's own hash and length.
func archivedURLRow(item evidence.ArchivedItem, body []byte) URLRow {
	host := ""
	if u, err := url.Parse(item.Original); err == nil {
		host = u.Hostname()
	}
	kind := "js"
	if strings.Contains(strings.ToLower(item.MIMEType), "json") {
		kind = "other"
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	return URLRow{
		Host:        host,
		URL:         item.Original,
		StatusCode:  200,
		ContentType: item.MIMEType,
		Title:       item.MIMEType,
		Kind:        kind,
		Source:      "wayback-archive",
		BodyHash:    hash,
	}
}

// signalsClient is the pinned client the confirmer uses: netguard dialling, no redirect
// following, a short timeout. Built here rather than borrowed so the confirmer cannot
// accidentally inherit a more permissive transport.
func (r *Runner) signalsClient() *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           netguard.DialContext,
			TLSClientConfig:       &cryptotls.Config{InsecureSkipVerify: true, MinVersion: cryptotls.VersionTLS12},
			TLSHandshakeTimeout:   5 * time.Second,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
			ResponseHeaderTimeout: 8 * time.Second,
		},
	}
}
