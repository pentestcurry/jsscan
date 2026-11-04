package platform

import (
	"context"
	"fmt"
	"jsscan/internal/crawl"
	"jsscan/internal/signals"
	"strings"
	"time"
)

// probeWebSockets dials each source=ws-discovery endpoint and records the handshake
// verdict on its URL row for the URI page. Only the handshake is attempted —
// crawl.ProbeWebSocket sends no frame — and the pass is bounded and context-aware.
func (r *Runner) probeWebSockets(ctx context.Context, id string, urls []URLRow) {

	seen := make(map[string]struct{}, len(urls))
	probed, connected := 0, 0
	for _, u := range urls {
		if u.Source != "ws-discovery" || u.URL == "" {
			continue
		}
		if _, dup := seen[u.URL]; dup {
			continue
		}
		seen[u.URL] = struct{}{}
		if probed >= maxWSProbes || ctx.Err() != nil {
			break
		}
		verdict := crawl.ProbeWebSocket(ctx, u.URL, 5*time.Second)
		if err := r.Store.SetURLWSStatus(id, u.URL, verdict); err != nil {
			continue
		}
		probed++
		if verdict == crawl.WSConnected {
			connected++
		}
	}
	if probed > 0 {
		r.emit(id, "crawling", 96, fmt.Sprintf("realtime probe: %d endpoint(s) dialled, %d connected", probed, connected))
	}
}

// confirmSignals runs the opt-in active pass. It is the narrowest part of the pipeline:
// GET only, one harmless canary per request, a fixed budget per shape, and the same
// netguard-pinned, no-cross-host-redirect client the crawl uses. A parameter is only
// replayed where it can actually be sent — as a query string — and anything that cannot
// be confirmed is simply not reported.
func (r *Runner) confirmSignals(ctx context.Context, id string) []signals.Finding {
	if ctx.Err() != nil {
		return nil
	}
	client := r.signalsClient()
	var out []signals.Finding

	params, _ := r.Store.loadParams(ctx, id)
	paramUsed, redirectUsed := 0, 0
	for _, p := range params {
		if ctx.Err() != nil || paramUsed >= maxConfirmParams {
			break
		}
		if p.ParamType != "query" || p.ParamName == "" {
			continue
		}
		target := p.Endpoint
		if target == "" || !strings.Contains(target, "?") {
			continue
		}
		if signals.RedirectParam(p.ParamName) {
			if redirectUsed >= maxConfirmRedirect {
				continue
			}
			redirectUsed++
			out = append(out, signals.ConfirmRedirect(client, target, p.ParamName, signals.NewCanary())...)
			continue
		}
		paramUsed++
		out = append(out, signals.ConfirmReflection(client, target, p.ParamName, signals.NewCanary())...)
	}

	page, err := r.Store.GetURLPageByHostByID(id, 0, 500, "in_scope", "", "")
	if err == nil && ctx.Err() == nil {

		hosts, _ := r.Store.loadHosts(ctx, id)
		nextHosts := make(map[string]bool, len(hosts))
		for _, h := range hosts {
			for _, tech := range h.TechHints {
				if strings.Contains(strings.ToLower(tech), "next") {
					nextHosts[strings.ToLower(h.Host)] = true
					break
				}
			}
		}
		middlewareUsed := 0
		for _, u := range page.Items {
			if ctx.Err() != nil || middlewareUsed >= maxConfirmMiddleware {
				break
			}
			if !nextHosts[strings.ToLower(u.Host)] {
				continue
			}
			if u.StatusCode != 401 && u.StatusCode != 403 {
				continue
			}
			middlewareUsed++
			out = append(out, signals.ConfirmMiddlewareBypass(client, u.URL)...)
		}

		seenHost := make(map[string]bool, 16)
		for _, u := range page.Items {
			if ctx.Err() != nil {
				break
			}
			if u.Host == "" || u.URL == "" || seenHost[u.Host] {
				continue
			}
			seenHost[u.Host] = true
			out = append(out, signals.ConfirmCORS(client, u.URL)...)
		}
		for n, u := range page.Items {
			if ctx.Err() != nil || n >= maxConfirmCache {
				break
			}
			if u.URL == "" {
				continue
			}
			out = append(out, signals.ConfirmCache(client, u.URL, signals.NewCanary())...)
		}
	}
	return out
}
