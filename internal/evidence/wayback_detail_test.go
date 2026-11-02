package evidence

import "testing"

func TestWaybackMimetypeDetail(t *testing.T) {
	if got := waybackMimetypeDetail("application/javascript"); got != "mimetype: application/javascript" {
		t.Errorf("detail = %q", got)
	}
	if got := waybackMimetypeDetail("  "); got != "" {
		t.Errorf("empty mimetype produced %q", got)
	}
}
