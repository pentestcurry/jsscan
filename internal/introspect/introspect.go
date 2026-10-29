// Package introspect decodes credential structure offline — no network; output
// is metadata only: JWT claim sets, AWS access-key account reconstruction, and
// GitHub's classic-token checksum. Results backfill scan_secrets.token_meta_json
// next to the two-tier policy verdict.
package introspect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Claims is the offline view of a JWT payload. Expired=true means the exp
// claim lies in the past — recorded as metadata, never as a verdict.
type Claims struct {
	Iss     string `json:"iss,omitempty"`
	Sub     string `json:"sub,omitempty"`
	Aud     string `json:"aud,omitempty"`
	Role    string `json:"role,omitempty"`
	Exp     int64  `json:"exp,omitempty"`
	Expired bool   `json:"expired,omitempty"`
	Valid   bool   `json:"valid"`
}

// DecodeJWT parses the middle segment of a three-segment JWT. The signature is
// never verified offline (there is no key); only structure is read.
func DecodeJWT(v string) (Claims, error) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return Claims{}, fmt.Errorf("not a three-segment JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("payload not base64url: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return Claims{}, fmt.Errorf("payload not JSON: %w", err)
	}
	c := Claims{Valid: true}
	c.Iss, _ = m["iss"].(string)
	c.Sub, _ = m["sub"].(string)
	c.Role, _ = m["role"].(string)
	if aud, ok := m["aud"]; ok {
		switch v := aud.(type) {
		case string:
			c.Aud = v
		case []any:
			if len(v) > 0 {
				c.Aud = fmt.Sprint(v[0])
			}
		}
	}
	if e, ok := m["exp"].(float64); ok && e > 0 {
		c.Exp = int64(e)
		if c.Exp < time.Now().Unix() {
			c.Expired = true
		}
	}
	return c, nil
}
