package platform

import "context"

// HostSummary is the count-level view of a scan's hosts: what the scan-open
// shell and every SSE refresh carry, instead of the full host array (4.4 MB on
// the reference estate, every host's TLS info parsed). The Hosts tab fetches
// the rows through ScanHosts when it opens.
type HostSummary struct {
	Total           int            `json:"total"`
	AliveTotal      int            `json:"alive_total"`
	AliveInScope    int            `json:"alive_in_scope"`
	AliveOutOfScope int            `json:"alive_out_of_scope"`
	OutOfScope      int            `json:"out_of_scope"`
	ByStatus        map[string]int `json:"by_status"`
}

// hostSummary computes the summary from light (host + status) rows that the
// exclusions have already been applied to — the same rows and the same
// semantics scopeStats reads, so the two never disagree.
func hostSummary(marked []HostRow) *HostSummary {
	hs := &HostSummary{ByStatus: map[string]int{}}
	for _, h := range marked {
		hs.Total++
		if h.OutOfScope {
			hs.OutOfScope++
		}
		if h.Status != "" {
			hs.ByStatus[h.Status]++
		}
		if h.Status == "alive" {
			hs.AliveTotal++
			if h.OutOfScope {
				hs.AliveOutOfScope++
			} else {
				hs.AliveInScope++
			}
		}
	}
	return hs
}

// ScanHosts is the Hosts tab read: the full host rows (TLS info, tech hints,
// takeover fields) with the scan's exclusions applied, exactly as the shell
// used to carry them. It runs on the WAL reader pool and is fetched once per
// scan visit, not on every refresh.
func (s *Store) ScanHosts(ctx context.Context, id string) ([]HostRow, error) {
	hosts, err := s.loadHosts(ctx, id)
	if err != nil {
		return nil, err
	}
	ex, err := s.loadExclusions(ctx, id)
	if err != nil {
		return nil, err
	}
	marked, _, _ := ApplyHostExclusions(hosts, ex)
	return marked, nil
}

// ScanNames is the names read: every enumerated name with its sources, the
// same rows the shell used to carry. The caller pages and filters; names are
// short strings, and the whole set is what a page's totals must describe.
func (s *Store) ScanNames(ctx context.Context, id string) ([]NameRow, error) {
	return s.loadNames(ctx, id)
}

// nameCount is the shell's cheap stand-in for the names array.
func (s *Store) nameCount(ctx context.Context, id string) int {
	var n int
	if err := s.readDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_names WHERE scan_id=?`, id).Scan(&n); err != nil {
		return 0
	}
	return n
}
