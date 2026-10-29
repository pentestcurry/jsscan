package live

import (
	"context"
	"errors"
	"net"
	"strings"

	"jsscan/internal/dns"
)

type TakeoverSignature struct {
	Provider         string
	CNAMESuffixes    []string
	BodyFingerprints []string
	StatusCodes      []int
	// Claimable reports whether a third party can register the provider hostname.
	// Edge CDN hostnames cannot be re-registered, so a dangling record there is a
	// misconfiguration rather than an exploitable takeover.
	Claimable bool
}

// nonClaimableProviders are provider hostnames a third party cannot register even
// when the record is dangling. Everything not listed here is treated as claimable.
var nonClaimableProviders = map[string]struct{}{
	"AWS CloudFront": {},
}

func init() {
	for i := range takeoverSignatures {
		if _, bad := nonClaimableProviders[takeoverSignatures[i].Provider]; bad {
			continue
		}
		takeoverSignatures[i].Claimable = true
	}
}

var takeoverSignatures = []TakeoverSignature{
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

// cnameTargetState reports whether the CNAME target resolves, and whether the
// resolver confirmed it does not exist. A transient resolver error yields
// (false, false) so an outage can never be mistaken for a dangling record.
func cnameTargetState(ctx context.Context, resolver dns.Resolver, cname string) (resolves bool, nxdomain bool) {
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
func CheckTakeover(ctx context.Context, cname, body string, statusCode int, resolver dns.Resolver) (string, bool, bool) {
	if cname == "" {
		return "", false, false
	}

	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	bodyLower := strings.ToLower(body)

	for _, sig := range takeoverSignatures {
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

		resolves, nxdomain := cnameTargetState(ctx, resolver, cname)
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
