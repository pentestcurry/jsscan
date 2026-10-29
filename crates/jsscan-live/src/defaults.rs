// Generated from internal/live/takeover.go by scratchpad/gen-takeover.py.
// Regenerate it rather than editing: the provider data is the Go list, verbatim.

use super::TakeoverSignature;

pub(crate) fn default_takeover_signatures() -> Vec<TakeoverSignature> {
    vec![
        TakeoverSignature::new(
            "AWS S3",
            &[".s3.amazonaws.com", ".s3-website.", ".s3-website-"],
            &["NoSuchBucket", "The specified bucket does not exist"],
            &[],
        ),
        TakeoverSignature::new(
            "GitHub Pages",
            &[".github.io"],
            &[
                "There isn't a GitHub Pages site here.",
                "Project doesn't exist",
                "GitHub Pages site not found",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Azure App Service",
            &[
                ".azurewebsites.net",
                ".trafficmanager.net",
                ".cloudapp.net",
                ".azurecontainer.io",
                ".azurefd.net",
            ],
            &[
                "404 Web Site not found",
                "This web app is stopped",
                "The resource you are looking for has been removed",
            ],
            &[404],
        ),
        TakeoverSignature::new(
            "Heroku",
            &[".herokuapp.com", ".herokudns.com", ".herokussl.com"],
            &[
                "No such app",
                "herokucdn.com/error-pages/no-such-app.html",
                "There is no app configured at that hostname",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Fastly",
            &[".fastly.net", ".map.fastly.net", ".global.prod.fastly.net"],
            &["Fastly error: unknown domain", "Unknown domain"],
            &[],
        ),
        TakeoverSignature::new(
            "Pantheon",
            &[".pantheonsite.io", ".gotpantheon.com"],
            &[
                "404 error unknown site!",
                "The gods are wise, but they do not know this site",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Vercel",
            &[".vercel.app", ".now.sh"],
            &[
                "Deployment not found",
                "This deployment could not be found",
                "The deployment you are looking for does not exist",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Netlify",
            &[".netlify.app", ".netlify.com"],
            &[
                "Not found - Request ID:",
                "Site not found",
                "Page not found",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Shopify",
            &[".myshopify.com"],
            &[
                "Sorry, this shop is currently unavailable",
                "This shop is not available",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Surge.sh",
            &[".surge.sh"],
            &["project not found", "surge.surge.sh"],
            &[],
        ),
        TakeoverSignature::new(
            "Zendesk",
            &[".zendesk.com"],
            &["Help Center Closed", "This help center no longer exists"],
            &[],
        ),
        TakeoverSignature::new(
            "AWS CloudFront",
            &[".cloudfront.net"],
            &["The request could not be satisfied", "Bad Request"],
            &[404, 403],
        ),
        TakeoverSignature::new(
            "Bitbucket",
            &[".bitbucket.io"],
            &["Repository not found", "The repository does not exist"],
            &[],
        ),
        TakeoverSignature::new(
            "Ghost",
            &[".ghost.io", ".ghost.org"],
            &[
                "The site you were looking for doesn't exist",
                "Ghost blog not found",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Tumblr",
            &[".tumblr.com"],
            &[
                "There's nothing here.",
                "Whatever you were looking for doesn't currently exist",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "WordPress.com",
            &[".wordpress.com"],
            &["Do you want to register", "This domain is not registered"],
            &[],
        ),
        TakeoverSignature::new(
            "Statuspage.io",
            &[".statuspage.io"],
            &["Page not found", "This page doesn't exist"],
            &[],
        ),
        TakeoverSignature::new(
            "Desk.com",
            &[".desk.com"],
            &["This desk has been deleted"],
            &[],
        ),
        TakeoverSignature::new(
            "Teamwork",
            &[".teamwork.com"],
            &["The project you're looking for has been moved or deleted"],
            &[],
        ),
        TakeoverSignature::new(
            "Helpjuice",
            &[".helpjuice.com"],
            &["We could not find the knowledge base you're looking for"],
            &[],
        ),
        TakeoverSignature::new(
            "Help Scout",
            &[".helpscoutdocs.com"],
            &["This collection does not exist", "This site doesn't exist"],
            &[],
        ),
        TakeoverSignature::new(
            "Cargo Collective",
            &[".cargocollective.com"],
            &["404 Not Found", "Project not found"],
            &[],
        ),
        TakeoverSignature::new(
            "UptimeRobot",
            &[".uptimerobot.com"],
            &["Monitor not found"],
            &[],
        ),
        TakeoverSignature::new(
            "Tilda",
            &[".tilda.ws"],
            &["Domain is not configured", "Project not found"],
            &[],
        ),
        TakeoverSignature::new(
            "Unbounce",
            &[".unbouncepages.com"],
            &[
                "The requested URL was not found on this server",
                "Unbounce page not found",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Webflow",
            &[".webflow.io"],
            &[
                "The page you are looking for doesn't exist or has been moved",
                "Webflow page not found",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Wix",
            &[".wixsite.com"],
            &[
                "This site was not found",
                "The website you are looking for is not available",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Squarespace",
            &[".squarespace.com"],
            &[
                "No Such Account",
                "You're Almost There",
                "Account Not Found",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "ReadMe.io",
            &[".readme.io"],
            &["Project doesn't exist", "Project not found"],
            &[],
        ),
        TakeoverSignature::new(
            "Freshdesk",
            &[".freshdesk.com"],
            &[
                "Helpdesk not found",
                "The support portal you're looking for doesn't exist",
            ],
            &[],
        ),
        TakeoverSignature::new(
            "Intercom",
            &[".intercom.io", ".intercom.help"],
            &["This site is not available", "This app has been deleted"],
            &[],
        ),
        TakeoverSignature::new(
            "UserVoice",
            &[".uservoice.com"],
            &["This UserVoice subdomain is not available"],
            &[],
        ),
    ]
}
