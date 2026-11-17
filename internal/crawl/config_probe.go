package crawl

import (
	"net/http"
	"net/url"
	"strings"
)

// configProbePaths are the config and secret files deployments leak most often. They are
// requested once per seeded host, on top of whatever the crawl discovers, because nothing
// links to them: no link, no sitemap entry, no script reference. A `.env` or a runtime
// config served by the edge is one of the most common hardcoded-credential findings on an
// authorised assessment, and the crawl alone will never reach it.
var configProbePaths = []string{
	"/config.json",
	"/config.js",
	"/env.js",
	"/env.json",
	"/runtime-config.js",
	"/appsettings.json",
	"/appsettings.Development.json",
	"/settings.json",
	"/manifest.json",
	"/.env",
	"/.env.local",
	"/.env.development",
	"/.env.production",
	"/.env.example",
	"/assets/config.json",
	"/static/config.json",
	"/config/config.json",
	"/config/appsettings.json",
	"/api/config",
	"/api/v1/config",
	"/.well-known/appconfig.json",
	"/web.config",
	"/parameters.json",
	"/secrets.json",
	"/credentials.json",
	"/firebase-config.json",
	"/service-account.json",
	"/google-services.json",
	"/debug.json",
	"/version.json",
	"/build.json",
	"/asset-manifest.json",
	"/static/js/config.js",
	"/js/config.js",
	"/js/env.js",
	"/config/index.js",
	"/server/config.json",
	"/nuxt.config.js",
	"/next.config.js",
	// GraphQL discovery (graphw00f's most common two) and the agentic well-known
	// files. These are static additions: a hidden endpoint/file has nothing that
	// links to it, so no fingerprint can select it.
	"/graphql",
	"/graphiql",
	"/.well-known/ai-catalog.json",
	"/mcp/server-cards.json",
	"/agent-card.json",
	"/oauth-protected-resource",
	"/llms.txt",
	"/.well-known/ai-plugin.json",
}

// configProbeSets are the credential-bearing classes that only a matching stack is
// likely to serve. They are added after the root page is fetched, when its headers and
// body name the stack: a plain host pays for the base list only, which is what keeps a
// non-matching host's cost unchanged. The order is the priority order when the per-host
// budget cannot fit every matched set.
var configProbeSets = []struct {
	name  string
	paths []string
}{
	{"git", []string{
		"/.git/config", "/.git/HEAD", "/.git/logs/HEAD",
		"/.git/packed-refs", "/.git/refs/heads/main", "/.git/refs/heads/master",
	}},
	{"spring", []string{
		"/actuator/env", "/actuator/configprops", "/actuator/heapdump",
		"/actuator/mappings", "/actuator/beans", "/actuator/threaddump",
		"/v3/api-docs", "/swagger-ui.html",
	}},
	{"frontend", []string{
		"/.env.bak", "/.env.old", "/.env.save",
		"/.env.development.local", "/.env.production.local",
		"/vite.config.js", "/vite.config.ts", "/nuxt.config.ts",
		"/assets/environment.json", "/assets/env.js",
	}},
	{"devserver", []string{
		"/.npmrc", "/.netrc", "/.pypirc", "/.htpasswd",
		"/.aws/credentials", "/.aws/config",
		"/.kube/config",
		"/terraform.tfstate", "/terraform.tfstate.backup",
		"/swagger.json", "/openapi.json", "/docker-compose.yml",
		"/docker-compose.override.yml",
		"/error_log", "/.DS_Store",
		"/.env.backup", "/.env.bak2", "/.env.staging", "/.env.test",
		"/backup.sql", "/database.sql", "/dump.sql",
		"/.git-credentials",
		"/CI/config.yml",
	}},
	{"ci", []string{
		"/.github/workflows/deploy.yml",
		"/.github/workflows/release.yml",
		"/.circleci/config.yml",
		"/Jenkinsfile",
		"/.travis.yml",
		"/.gitlab-ci.yml",
		"/bitbucket-pipelines.yml",
		"/azure-pipelines.yml",
		"/Makefile",
	}},
	{"nextjs", []string{
		"/.next/server/app-paths-manifest.json",
		"/.next/BUILD_ID",
		"/.next/server/middleware-manifest.json",
		"/.next/server/pages-manifest.json",
	}},
	{"graphql", []string{
		"/api/graphql", "/api/graphiql", "/v1/graphql", "/v2/graphql",
		"/query", "/graphql/console", "/graphql.php", "/gql", "/graph",
	}},
}

const (
	// maxConfigProbesPerHost bounds the guesswork per host: the base list plus
	// up to 25 conditional paths across the matched sets (the set order above
	// decides which extras survive when the budget is tight).
	maxConfigProbesPerHost = 64
	// maxConfigProbesPerRun bounds the guesswork across a scan, so a 500-host enumeration
	// cannot turn into 20,000 probe requests. An unlimited crawl lifts it.
	maxConfigProbesPerRun = 600
	// configProbePriority puts deliberate guesses behind everything the crawl actually found,
	// so a discovered script is always fetched before a probed path.
	configProbePriority = 99
)

func probePriorityFor(source, raw string) int {
	if isProbeSource(source) {
		return configProbePriority
	}
	return priorityOf(raw)
}

// isProbeSource reports whether a fetch is a deliberate config-path guess. Probes are bounded
// by maxConfigProbesPerHost and maxConfigProbesPerRun instead of by the crawl's own ceilings,
// so both the request cap and the recorded-row cap step over them — otherwise the guesses
// would spend the budget the crawl needs for real discovery, and a capped scan would come back
// full of probe rows with none of the host's own pages.
func isProbeSource(source string) bool {
	return source == "config-probe"
}

// fingerprintHost names the stacks a response reveals. It is deliberately narrow:
// a false positive spends probes on a stack the host does not run, and the base
// list already covers the paths every host might serve.
func fingerprintHost(headers http.Header, body string) map[string]bool {
	fps := make(map[string]bool, 6)
	low := strings.ToLower(body)
	server := strings.ToLower(headers.Get("Server"))
	if strings.Contains(low, "__next_data__") || strings.Contains(low, "/_next/") || headers.Get("X-Nextjs-Cache") != "" {
		fps["frontend"] = true
		fps["nextjs"] = true
	}
	if headers.Get("X-GitHub-Actions") != "" || strings.Contains(low, "github actions") {
		fps["ci"] = true
	}
	if headers.Get("X-Application-Context") != "" || strings.Contains(low, "whitelabel error page") ||
		strings.Contains(low, "/actuator") || strings.Contains(server, "spring") {
		fps["spring"] = true
	}
	if strings.Contains(low, "/@vite/client") || strings.Contains(low, "vite/client") {
		fps["frontend"] = true
		fps["devserver"] = true
	}
	if strings.Contains(low, "__nuxt__") || strings.Contains(low, "/_nuxt/") {
		fps["frontend"] = true
	}
	if strings.Contains(low, "ng-version") || strings.Contains(low, "ng-app") {
		fps["frontend"] = true
	}
	if strings.Contains(server, "github") || headers.Get("X-GitHub-Request-Id") != "" {
		fps["git"] = true
	}
	if strings.Contains(low, "graphql") || strings.Contains(low, "graphiql") || strings.Contains(low, "apollo") {
		fps["graphql"] = true
	}
	if strings.Contains(low, "webpack-dev-server") || strings.Contains(low, "__webpack_hmr") ||
		strings.Contains(low, "index of /") {
		fps["devserver"] = true
	}
	return fps
}

// configProbeExtraPaths is the conditional part of the probe: the matched sets'
// paths, minus anything the base list already asks for, in set order. The
// enqueue cap (maxConfigProbesPerHost) is the final budget.
func configProbeExtraPaths(headers http.Header, body string) []string {
	fps := fingerprintHost(headers, body)
	if len(fps) == 0 {
		return nil
	}
	base := make(map[string]bool, len(configProbePaths))
	for _, p := range configProbePaths {
		base[p] = true
	}
	added := make(map[string]bool, 32)
	var out []string
	for _, set := range configProbeSets {
		if !fps[set.name] {
			continue
		}
		for _, p := range set.paths {
			if base[p] || added[p] {
				continue
			}
			added[p] = true
			out = append(out, p)
		}
	}
	return out
}

// isRootURL reports whether a seed URL is the host root, the response whose
// headers and body are the fingerprint.
func isRootURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Path == "" || u.Path == "/"
}
