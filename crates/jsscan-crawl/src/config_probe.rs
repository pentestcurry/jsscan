//! Config-path probing: the files nothing links to.
//!
//! Ported from `internal/crawl/config_probe.go`. A deployment's `.env`, runtime config or
//! service-account file is never referenced by a page, a sitemap or a script — the crawl
//! alone cannot reach it. These paths are requested once per seeded host on top of whatever
//! the crawl found.
//!
//! Two budgets keep the guesswork honest: 128 paths per host and 600 per scan (an unlimited
//! crawl lifts the latter). The base list costs every host the same; the conditional sets are
//! added only when the root page's headers or body name the stack, so a plain host pays for
//! nothing it cannot serve. The per-host cap must cover the base plus every set (117 today):
//! a cap below that silently drops the tail of a matched set, which is where the
//! credential-bearing paths sit.

/// The config and secret files deployments leak most often.
pub const CONFIG_PROBE_PATHS: [&str; 47] = [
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
    "/graphql",
    "/graphiql",
    "/.well-known/ai-catalog.json",
    "/mcp/server-cards.json",
    "/agent-card.json",
    "/oauth-protected-resource",
    "/llms.txt",
    "/.well-known/ai-plugin.json",
];

/// Paths that only a matching stack is likely to serve, in priority order.
pub const CONFIG_PROBE_SETS: [(&str, &[&str]); 7] = [
    (
        "git",
        &[
            "/.git/config",
            "/.git/HEAD",
            "/.git/logs/HEAD",
            "/.git/packed-refs",
            "/.git/refs/heads/main",
            "/.git/refs/heads/master",
        ],
    ),
    (
        "spring",
        &[
            "/actuator/env",
            "/actuator/configprops",
            "/actuator/heapdump",
            "/actuator/mappings",
            "/actuator/beans",
            "/actuator/threaddump",
            "/v3/api-docs",
            "/swagger-ui.html",
        ],
    ),
    (
        "frontend",
        &[
            "/.env.bak",
            "/.env.old",
            "/.env.save",
            "/.env.development.local",
            "/.env.production.local",
            "/vite.config.js",
            "/vite.config.ts",
            "/nuxt.config.ts",
            "/assets/environment.json",
            "/assets/env.js",
        ],
    ),
    (
        "devserver",
        &[
            "/.npmrc",
            "/.netrc",
            "/.pypirc",
            "/.htpasswd",
            "/.aws/credentials",
            "/.aws/config",
            "/.kube/config",
            "/terraform.tfstate",
            "/terraform.tfstate.backup",
            "/swagger.json",
            "/openapi.json",
            "/docker-compose.yml",
            "/docker-compose.override.yml",
            "/error_log",
            "/.DS_Store",
            "/.env.backup",
            "/.env.bak2",
            "/.env.staging",
            "/.env.test",
            "/backup.sql",
            "/database.sql",
            "/dump.sql",
            "/.git-credentials",
            "/CI/config.yml",
        ],
    ),
    (
        "ci",
        &[
            "/.github/workflows/deploy.yml",
            "/.github/workflows/release.yml",
            "/.circleci/config.yml",
            "/Jenkinsfile",
            "/.travis.yml",
            "/.gitlab-ci.yml",
            "/bitbucket-pipelines.yml",
            "/azure-pipelines.yml",
            "/Makefile",
        ],
    ),
    (
        "nextjs",
        &[
            "/.next/server/app-paths-manifest.json",
            "/.next/BUILD_ID",
            "/.next/server/middleware-manifest.json",
            "/.next/server/pages-manifest.json",
        ],
    ),
    (
        "graphql",
        &[
            "/api/graphql",
            "/api/graphiql",
            "/v1/graphql",
            "/v2/graphql",
            "/query",
            "/graphql/console",
            "/graphql.php",
            "/gql",
            "/graph",
        ],
    ),
];

/// The per-host budget: the base list plus every conditional set (47 + 70 = 117),
/// rounded up. The run cap below is the real bound on a multi-host scan; this one
/// only has to be large enough that a fingerprint-matched host is not truncated
/// before its most credential-bearing paths.
pub const MAX_CONFIG_PROBES_PER_HOST: usize = 128;
/// The per-scan budget, so a 500-host enumeration cannot become 20,000 guesses.
pub const MAX_CONFIG_PROBES_PER_RUN: usize = 600;
/// Deliberate guesses queue behind everything the crawl actually found.
pub const CONFIG_PROBE_PRIORITY: i64 = 99;

/// Whether a fetch is one of these deliberate guesses.
pub fn is_probe_source(source: &str) -> bool {
    source == "config-probe"
}

/// The stacks a response's headers and body reveal.
///
/// Deliberately narrow: a false positive spends probes on a stack the host does not run, and
/// the base list already covers the paths every host might serve.
pub fn fingerprint_host(
    headers: &crate::http1::Head,
    body: &str,
) -> std::collections::HashSet<&'static str> {
    let mut found = std::collections::HashSet::new();
    let low = body.to_lowercase();
    let server = headers.header("server").unwrap_or("").to_lowercase();
    let has = |name: &str| headers.header(name).is_some();

    if low.contains("__next_data__") || low.contains("/_next/") || has("x-nextjs-cache") {
        found.insert("frontend");
        found.insert("nextjs");
    }
    if has("x-github-actions") || low.contains("github actions") {
        found.insert("ci");
    }
    if has("x-application-context")
        || low.contains("whitelabel error page")
        || low.contains("/actuator")
        || server.contains("spring")
    {
        found.insert("spring");
    }
    if low.contains("/@vite/client") || low.contains("vite/client") {
        found.insert("frontend");
        found.insert("devserver");
    }
    if low.contains("__nuxt__") || low.contains("/_nuxt/") {
        found.insert("frontend");
    }
    if low.contains("ng-version") || low.contains("ng-app") {
        found.insert("frontend");
    }
    if server.contains("github") || has("x-github-request-id") {
        found.insert("git");
    }
    if low.contains("graphql") || low.contains("graphiql") || low.contains("apollo") {
        found.insert("graphql");
    }
    if low.contains("webpack-dev-server")
        || low.contains("__webpack_hmr")
        || low.contains("index of /")
    {
        found.insert("devserver");
    }
    found
}

/// The matched sets' paths, minus anything the base list already asks for, in set order.
pub fn extra_paths(headers: &crate::http1::Head, body: &str) -> Vec<String> {
    let fingerprints = fingerprint_host(headers, body);
    if fingerprints.is_empty() {
        return Vec::new();
    }
    let mut seen: std::collections::HashSet<&str> = CONFIG_PROBE_PATHS.iter().copied().collect();
    let mut out = Vec::new();
    for (name, paths) in CONFIG_PROBE_SETS {
        if !fingerprints.contains(name) {
            continue;
        }
        for path in paths {
            if seen.insert(path) {
                out.push((*path).to_string());
            }
        }
    }
    out
}

/// The paths to request for one host, base first then the matched extras, capped.
pub fn paths_for(headers: &crate::http1::Head, body: &str) -> Vec<String> {
    let mut out: Vec<String> = CONFIG_PROBE_PATHS
        .iter()
        .map(|path| (*path).to_string())
        .collect();
    out.extend(extra_paths(headers, body));
    out.truncate(MAX_CONFIG_PROBES_PER_HOST);
    out
}

/// Whether a URL is the host root, whose response is the fingerprint.
pub fn is_root_url(raw: &str) -> bool {
    match url::Url::parse(raw) {
        Ok(parsed) => matches!(parsed.path(), "" | "/"),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(pairs: &[(&str, &str)]) -> crate::http1::Head {
        crate::http1::Head {
            status: 200,
            headers: pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    #[test]
    fn a_plain_host_pays_for_the_base_list_only() {
        let paths = paths_for(&head(&[("server", "nginx")]), "<html>hello</html>");
        assert_eq!(paths.len(), CONFIG_PROBE_PATHS.len());
        assert!(paths.contains(&"/.env".to_string()));
    }

    #[test]
    fn a_nextjs_host_also_gets_the_frontend_and_nextjs_sets() {
        let paths = paths_for(&head(&[]), "<script>__NEXT_DATA__</script>");
        assert!(paths.contains(&"/.env.bak".to_string()));
        assert!(paths.contains(&"/vite.config.ts".to_string()));
        assert!(paths.contains(&"/.next/BUILD_ID".to_string()));
        assert_eq!(
            paths.len(),
            CONFIG_PROBE_PATHS.len() + 14,
            "no duplicates, two sets"
        );
    }

    #[test]
    fn a_ci_host_gets_the_pipeline_set_only_when_fingerprinted() {
        let plain = paths_for(&head(&[("server", "nginx")]), "<html>hello</html>");
        assert!(!plain.contains(&"/Jenkinsfile".to_string()));
        assert!(!plain.contains(&"/.gitlab-ci.yml".to_string()));

        let ci = paths_for(&head(&[("x-github-actions", "run")]), "");
        for path in [
            "/.github/workflows/deploy.yml",
            "/Jenkinsfile",
            "/.gitlab-ci.yml",
            "/azure-pipelines.yml",
            "/Makefile",
        ] {
            assert!(ci.contains(&path.to_string()), "missing {path}");
        }
        assert!(!ci.contains(&"/.git/config".to_string()));
    }

    #[test]
    fn a_devserver_host_gets_the_credential_bearing_paths() {
        let paths = extra_paths(&head(&[]), "index of /");
        for path in [
            "/.env.backup",
            "/.git-credentials",
            "/backup.sql",
            "/.aws/config",
            "/docker-compose.override.yml",
            "/CI/config.yml",
        ] {
            assert!(paths.contains(&path.to_string()), "missing {path}");
        }
    }

    #[test]
    fn a_spring_host_gets_its_actuator_paths_but_not_the_git_set() {
        let headers = head(&[("x-application-context", "app:prod")]);
        let paths = paths_for(&headers, "");
        assert!(paths.contains(&"/actuator/heapdump".to_string()));
        assert!(!paths.contains(&"/.git/config".to_string()));
    }

    #[test]
    fn a_host_matching_every_set_keeps_every_conditional_path() {
        let paths = paths_for(
            &head(&[
                ("server", "github.com"),
                ("x-application-context", "x"),
                ("x-github-actions", "run"),
            ]),
            "__NEXT_DATA__ /_nuxt/ graphql apollo vite/client index of /",
        );
        let conditional: usize = CONFIG_PROBE_SETS.iter().map(|(_, set)| set.len()).sum();
        assert_eq!(
            paths.len(),
            CONFIG_PROBE_PATHS.len() + conditional,
            "a fully fingerprinted host must not lose the tail of a set"
        );
        assert!(paths.contains(&"/.git-credentials".to_string()));
        assert!(paths.contains(&"/CI/config.yml".to_string()));
        assert!(paths.len() <= MAX_CONFIG_PROBES_PER_HOST);
    }

    #[test]
    fn the_root_is_recognised() {
        assert!(is_root_url("https://a.test/"));
        assert!(is_root_url("https://a.test"));
        assert!(!is_root_url("https://a.test/app.js"));
    }
}
