package crawl

import "net/url"

// LinksFromHTML returns the scripts and links a document names, resolved against base.
//
// It is the same extractor the crawl runs on a fetched page, exported so a DOM produced
// by a browser can be handed to the normal crawl path instead of being analysed by a
// second implementation: the render pass discovers URLs, and the crawl fetches and reads
// them the way it reads every other URL.
func LinksFromHTML(html, base string) []URLRecord {
	u, err := url.Parse(base)
	if err != nil {
		return nil
	}
	ex := extractHTML(u, html)
	out := make([]URLRecord, 0, len(ex.Scripts)+len(ex.Links))
	for _, s := range ex.Scripts {
		out = append(out, URLRecord{Host: hostOf(s), URL: s, Kind: "js", Source: "render"})
	}
	for _, l := range ex.Links {
		out = append(out, URLRecord{Host: hostOf(l), URL: l, Kind: "page", Source: "render"})
	}
	return out
}
