//! Form login and token refresh: the transport adapter and the refresh thread.

use super::*;

/// The login/refresh transport over the runner's POST seam.
struct PostTransport<P> {
    post: Arc<P>,
}

impl<P> jsscan_auth::Transport for PostTransport<P>
where
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched> + Send + Sync,
{
    fn send(
        &mut self,
        request: &jsscan_auth::HttpRequest,
    ) -> Result<jsscan_auth::HttpResponse, String> {
        let fetched = (self.post)(
            &request.method,
            &request.url,
            &request.headers,
            &request.body,
        )
        .map_err(|error| error.to_string())?;
        Ok(jsscan_auth::HttpResponse {
            status: fetched.status,
            headers: fetched.headers.headers.clone(),
            body: fetched.body,
        })
    }
}

/// Stops the refresh thread and waits for it when the scan ends.
pub(crate) struct RefreshGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Run the form login from the stored config and start the refresh thread.
///
/// With no config this leaves the identity at `options.auth_headers` and returns `None`.
pub(crate) fn prepare_auth<P>(
    store: &Store,
    scan_id: &str,
    identity: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    post: Arc<P>,
) -> Option<RefreshGuard>
where
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched>
        + Send
        + Sync
        + 'static,
{
    let value = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()?
        .options
        .auth_config?;
    let mut auth: jsscan_auth::AuthConfig = serde_json::from_value(value).ok()?;
    let mut jar = jsscan_auth::PersistentCookieJar::new();
    jar.install(&auth.cookies);

    if auth.form_login.is_some() {
        let mut transport = PostTransport {
            post: Arc::clone(&post),
        };
        if let Err(error) = auth.login(&mut transport, &mut jar) {
            eprintln!("form login {scan_id}: {error}");
        }
    }
    let headers = auth.identity_headers(Some(&jar));
    if let Ok(mut current) = identity.lock() {
        *current = headers;
    }

    let refresh = auth.token_refresh.clone()?;
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_identity = Arc::clone(&identity);
    let thread_post = Arc::clone(&post);
    let mut thread_auth = auth;
    let thread_scan_id = scan_id.to_string();
    let handle = std::thread::Builder::new()
        .name(format!("auth-refresh-{thread_scan_id}"))
        .spawn(move || {
            let interval = refresh.interval();
            loop {
                let mut transport = PostTransport {
                    post: Arc::clone(&thread_post),
                };
                if let Err(error) = refresh.refresh(&mut transport, &mut thread_auth) {
                    eprintln!("token refresh {thread_scan_id}: {error}");
                }
                let bearer = thread_auth.bearer_token.clone();
                if let Ok(mut headers) = thread_identity.lock() {
                    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
                    if !bearer.is_empty() {
                        headers.push(("Authorization".to_string(), format!("Bearer {bearer}")));
                    }
                }
                let mut waited = std::time::Duration::ZERO;
                while waited < interval && !thread_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    waited += std::time::Duration::from_millis(100);
                }
                if thread_stop.load(Ordering::Relaxed) {
                    return;
                }
            }
        })
        .ok()?;

    Some(RefreshGuard {
        stop,
        handle: Some(handle),
    })
}
