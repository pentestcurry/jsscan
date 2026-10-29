package crawl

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
}

const (
	// maxConfigProbesPerHost bounds the guesswork per host: a host that answers none of the
	// paths above costs exactly that many requests and leaves no rows behind.
	maxConfigProbesPerHost = 40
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
