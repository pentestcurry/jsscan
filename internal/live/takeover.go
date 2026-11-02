package live

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"jsscan/internal/dns"
)

type TakeoverSignature struct {
	Provider         string   `json:"provider"`
	CNAMESuffixes    []string `json:"cname_suffixes"`
	BodyFingerprints []string `json:"body_fingerprints,omitempty"`
	StatusCodes      []int    `json:"status_codes,omitempty"`
	// Claimable reports whether a third party can register the provider hostname.
	// Edge CDN hostnames cannot be re-registered, so a dangling record there is a
	// misconfiguration rather than an exploitable takeover. It is derived from
	// nonClaimableProviders and is never read from a fingerprint file: the safety
	// list is authoritative.
	Claimable bool `json:"-"`
}

var (
	takeoverMu sync.RWMutex
	// takeoverSignatures is swapped atomically by LoadTakeoverFingerprints. The
	// published slice is never mutated, so a reader may hold it after the lock.
	takeoverSignatures = defaultTakeoverSignatures()
	takeoverRevision   = "embedded-2026-10-23"
)

// nonClaimableProviders are provider hostnames a third party cannot register even
// when the record is dangling. Everything not listed here is treated as claimable.
var nonClaimableProviders = map[string]struct{}{
	"AWS CloudFront": {},
}

func applyClaimable(sigs []TakeoverSignature) {
	for i := range sigs {
		_, nonClaimable := nonClaimableProviders[sigs[i].Provider]
		sigs[i].Claimable = !nonClaimable
	}
}

// takeoverDocument is the refreshable fingerprint file: a revision and the
// signature set. The revision is recorded so a stale or unacknowledged reload
// is visible to the operator.
type takeoverDocument struct {
	Revision   string              `json:"revision"`
	Signatures []TakeoverSignature `json:"signatures"`
}

// LoadTakeoverFingerprints replaces the in-memory signature set atomically and
// returns its revision. An empty revision is derived from the file's sha256. A
// malformed document leaves the previous set in place.
func LoadTakeoverFingerprints(data []byte) (string, error) {
	var doc takeoverDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	if len(doc.Signatures) == 0 {
		return "", errors.New("fingerprint file has no signatures")
	}
	for _, sig := range doc.Signatures {
		if strings.TrimSpace(sig.Provider) == "" || len(sig.CNAMESuffixes) == 0 {
			return "", fmt.Errorf("invalid takeover signature %q", sig.Provider)
		}
	}
	applyClaimable(doc.Signatures)
	rev := strings.TrimSpace(doc.Revision)
	if rev == "" {
		sum := sha256.Sum256(data)
		rev = "sha256:" + hex.EncodeToString(sum[:])[:12]
	}
	takeoverMu.Lock()
	takeoverSignatures = doc.Signatures
	takeoverRevision = rev
	takeoverMu.Unlock()
	return rev, nil
}

// TakeoverFingerprints returns the active set and its revision.
func TakeoverFingerprints() ([]TakeoverSignature, string) {
	takeoverMu.RLock()
	defer takeoverMu.RUnlock()
	out := make([]TakeoverSignature, len(takeoverSignatures))
	copy(out, takeoverSignatures)
	return out, takeoverRevision
}

func defaultTakeoverSignatures() []TakeoverSignature {
	sigs := []TakeoverSignature{
		{
			Provider: "AWS S3",
			CNAMESuffixes: []string{
				".s3.amazonaws.com",
				".s3-website.",
				".s3-website-",
			},
			BodyFingerprints: []string{
				"NoSuchBucket",
				"The specified bucket does not exist",
			},
		},
		{
			Provider: "GitHub Pages",
			CNAMESuffixes: []string{
				".github.io",
			},
			BodyFingerprints: []string{
				"There isn't a GitHub Pages site here.",
				"Project doesn't exist",
				"GitHub Pages site not found",
			},
		},
		{
			Provider: "Azure App Service",
			CNAMESuffixes: []string{
				".azurewebsites.net",
				".trafficmanager.net",
				".cloudapp.net",
				".azurecontainer.io",
				".azurefd.net",
			},
			BodyFingerprints: []string{
				"404 Web Site not found",
				"This web app is stopped",
				"The resource you are looking for has been removed",
			},
			StatusCodes: []int{404},
		},
		{
			Provider: "Heroku",
			CNAMESuffixes: []string{
				".herokuapp.com",
				".herokudns.com",
				".herokussl.com",
			},
			BodyFingerprints: []string{
				"No such app",
				"herokucdn.com/error-pages/no-such-app.html",
				"There is no app configured at that hostname",
			},
		},
		{
			Provider: "Fastly",
			CNAMESuffixes: []string{
				".fastly.net",
				".map.fastly.net",
				".global.prod.fastly.net",
			},
			BodyFingerprints: []string{
				"Fastly error: unknown domain",
				"Unknown domain",
			},
		},
		{
			Provider: "Pantheon",
			CNAMESuffixes: []string{
				".pantheonsite.io",
				".gotpantheon.com",
			},
			BodyFingerprints: []string{
				"404 error unknown site!",
				"The gods are wise, but they do not know this site",
			},
		},
		{
			Provider: "Vercel",
			CNAMESuffixes: []string{
				".vercel.app",
				".now.sh",
			},
			BodyFingerprints: []string{
				"Deployment not found",
				"This deployment could not be found",
				"The deployment you are looking for does not exist",
			},
		},
		{
			Provider: "Netlify",
			CNAMESuffixes: []string{
				".netlify.app",
				".netlify.com",
			},
			BodyFingerprints: []string{
				"Not found - Request ID:",
				"Site not found",
				"Page not found",
			},
		},
		{
			Provider: "Shopify",
			CNAMESuffixes: []string{
				".myshopify.com",
			},
			BodyFingerprints: []string{
				"Sorry, this shop is currently unavailable",
				"This shop is not available",
			},
		},
		{
			Provider: "Surge.sh",
			CNAMESuffixes: []string{
				".surge.sh",
			},
			BodyFingerprints: []string{
				"project not found",
				"surge.surge.sh",
			},
		},
		{
			Provider: "Zendesk",
			CNAMESuffixes: []string{
				".zendesk.com",
			},
			BodyFingerprints: []string{
				"Help Center Closed",
				"This help center no longer exists",
			},
		},
		{
			Provider: "AWS CloudFront",
			CNAMESuffixes: []string{
				".cloudfront.net",
			},
			BodyFingerprints: []string{
				"The request could not be satisfied",
				"Bad Request",
			},
			StatusCodes: []int{404, 403},
		},
		{
			Provider: "Bitbucket",
			CNAMESuffixes: []string{
				".bitbucket.io",
			},
			BodyFingerprints: []string{
				"Repository not found",
				"The repository does not exist",
			},
		},
		{
			Provider: "Ghost",
			CNAMESuffixes: []string{
				".ghost.io",
				".ghost.org",
			},
			BodyFingerprints: []string{
				"The site you were looking for doesn't exist",
				"Ghost blog not found",
			},
		},
		{
			Provider: "Tumblr",
			CNAMESuffixes: []string{
				".tumblr.com",
			},
			BodyFingerprints: []string{
				"There's nothing here.",
				"Whatever you were looking for doesn't currently exist",
			},
		},
		{
			Provider: "WordPress.com",
			CNAMESuffixes: []string{
				".wordpress.com",
			},
			BodyFingerprints: []string{
				"Do you want to register",
				"This domain is not registered",
			},
		},
		{
			Provider: "Statuspage.io",
			CNAMESuffixes: []string{
				".statuspage.io",
			},
			BodyFingerprints: []string{
				"Page not found",
				"This page doesn't exist",
			},
		},
		{
			Provider: "Desk.com",
			CNAMESuffixes: []string{
				".desk.com",
			},
			BodyFingerprints: []string{
				"This desk has been deleted",
			},
		},
		{
			Provider: "Teamwork",
			CNAMESuffixes: []string{
				".teamwork.com",
			},
			BodyFingerprints: []string{
				"The project you're looking for has been moved or deleted",
			},
		},
		{
			Provider: "Helpjuice",
			CNAMESuffixes: []string{
				".helpjuice.com",
			},
			BodyFingerprints: []string{
				"We could not find the knowledge base you're looking for",
			},
		},
		{
			Provider: "Help Scout",
			CNAMESuffixes: []string{
				".helpscoutdocs.com",
			},
			BodyFingerprints: []string{
				"This collection does not exist",
				"This site doesn't exist",
			},
		},
		{
			Provider: "Cargo Collective",
			CNAMESuffixes: []string{
				".cargocollective.com",
			},
			BodyFingerprints: []string{
				"404 Not Found",
				"Project not found",
			},
		},
		{
			Provider: "UptimeRobot",
			CNAMESuffixes: []string{
				".uptimerobot.com",
			},
			BodyFingerprints: []string{
				"Monitor not found",
			},
		},
		{
			Provider: "Tilda",
			CNAMESuffixes: []string{
				".tilda.ws",
			},
			BodyFingerprints: []string{
				"Domain is not configured",
				"Project not found",
			},
		},
		{
			Provider: "Unbounce",
			CNAMESuffixes: []string{
				".unbouncepages.com",
			},
			BodyFingerprints: []string{
				"The requested URL was not found on this server",
				"Unbounce page not found",
			},
		},
		{
			Provider: "Webflow",
			CNAMESuffixes: []string{
				".webflow.io",
			},
			BodyFingerprints: []string{
				"The page you are looking for doesn't exist or has been moved",
				"Webflow page not found",
			},
		},
		{
			Provider: "Wix",
			CNAMESuffixes: []string{
				".wixsite.com",
			},
			BodyFingerprints: []string{
				"This site was not found",
				"The website you are looking for is not available",
			},
		},
		{
			Provider: "Squarespace",
			CNAMESuffixes: []string{
				".squarespace.com",
			},
			BodyFingerprints: []string{
				"No Such Account",
				"You're Almost There",
				"Account Not Found",
			},
		},
		{
			Provider: "ReadMe.io",
			CNAMESuffixes: []string{
				".readme.io",
			},
			BodyFingerprints: []string{
				"Project doesn't exist",
				"Project not found",
			},
		},
		{
			Provider: "Freshdesk",
			CNAMESuffixes: []string{
				".freshdesk.com",
			},
			BodyFingerprints: []string{
				"Helpdesk not found",
				"The support portal you're looking for doesn't exist",
			},
		},
		{
			Provider: "Intercom",
			CNAMESuffixes: []string{
				".intercom.io",
				".intercom.help",
			},
			BodyFingerprints: []string{
				"This site is not available",
				"This app has been deleted",
			},
		},
		{
			Provider: "UserVoice",
			CNAMESuffixes: []string{
				".uservoice.com",
			},
			BodyFingerprints: []string{
				"This UserVoice subdomain is not available",
			},
		},
	}
	applyClaimable(sigs)
	return sigs
}

// cnameTargetState reports whether the CNAME target resolves, and whether the
// resolver confirmed it does not exist. A transient resolver error yields
// (false, false) so an outage can never be mistaken for a dangling record.
func cnameTargetState(ctx context.Context, resolver dns.Resolver, cname string, quorum dns.QuorumFunc) (resolves bool, nxdomain bool) {
	if resolver == nil {
		resolver = netResolver{}
	}
	rctx, cancel := context.WithTimeout(ctx, defaultResolveTimeout)
	defer cancel()
	ips, err := resolver.LookupHost(rctx, cname)
	if err == nil && len(ips) > 0 {
		return true, false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		// One resolver saying NXDOMAIN is not enough for a takeover claim. A
		// second and third opinion over DoH must agree; a transport failure is
		// Unknown, never a dangling record.
		if quorum != nil {
			qctx, qcancel := context.WithTimeout(ctx, 6*time.Second)
			verdict := quorum(qctx, cname)
			qcancel()
			switch verdict {
			case dns.QuorumNXDOMAIN:
				return false, true
			case dns.QuorumExists:
				return true, false
			default:
				return false, false
			}
		}
		return false, true
	}
	return false, false
}

// CheckTakeover classifies a CNAME pointing at a provider hostname. It returns the
// provider, whether that provider's hostname can be re-registered by a third party,
// and whether the record is a genuine takeover candidate.
//
// A live provider response is not evidence of a takeover: the strongest signal is a
// confirmed NXDOMAIN on the CNAME target. While the target still resolves, only the
// provider's unclaimed-resource fingerprint counts, and a bare status code is never
// sufficient on its own when fingerprints are defined for that provider.
func CheckTakeover(ctx context.Context, cname, body string, statusCode int, resolver dns.Resolver, quorum dns.QuorumFunc) (string, bool, bool) {
	if cname == "" {
		return "", false, false
	}

	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	bodyLower := strings.ToLower(body)

	takeoverMu.RLock()
	sigs := takeoverSignatures
	takeoverMu.RUnlock()
	for _, sig := range sigs {
		matched := false
		for _, suffix := range sig.CNAMESuffixes {
			if strings.HasSuffix(cname, strings.ToLower(suffix)) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}

		resolves, nxdomain := cnameTargetState(ctx, resolver, cname, quorum)
		if nxdomain {
			// Only a claimable provider can actually be taken over. For an edge provider such
			// as CloudFront the hostname is assigned by the provider and cannot be registered
			// by anyone else, so the record stays informational.
			return sig.Provider, sig.Claimable, sig.Claimable
		}
		if !resolves {
			// Unresolved for an unconfirmed reason: not enough evidence either way.
			continue
		}

		fpMatched := false
		for _, fp := range sig.BodyFingerprints {
			if strings.Contains(bodyLower, strings.ToLower(fp)) {
				fpMatched = true
				break
			}
		}
		if !fpMatched && len(sig.BodyFingerprints) == 0 {
			for _, sc := range sig.StatusCodes {
				if statusCode == sc {
					fpMatched = true
					break
				}
			}
		}
		if fpMatched {
			// Same rule as the dead-target path: a fingerprint on a provider hostname nobody
			// can register is a misconfiguration, not a takeover.
			return sig.Provider, sig.Claimable, sig.Claimable
		}
	}

	return "", false, false
}
