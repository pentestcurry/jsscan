//! The verifier's HTTP transport.
//!
//! One probe per request, through the guarded dialler, with the provider's error body
//! kept — because that body is the rejection verdict. The profile is the `Verify` stage
//! in `jsscan-net`: certificates verified, no redirect following, five seconds.
//!
//! This is the only place the rules crate touches a socket, and it does so by
//! implementing a trait the rules crate defined. That keeps every decision testable
//! without a provider and keeps egress in the crate that already owns it.

use jsscan_net::client::{profile, ClientProfile, Stage, SCANNER_UA};
use jsscan_secrets::verify::{ProbeRequest, ProbeResponse, Transport};

use crate::session::Session;

/// A transport for one verification pass.
pub struct Prober {
    session: Session,
    profile: ClientProfile,
    user_agent: &'static str,
}

impl Default for Prober {
    fn default() -> Self {
        Self::new()
    }
}

impl Prober {
    pub fn new() -> Self {
        Self {
            session: Session::new(),
            profile: profile(Stage::Verify, 1),
            user_agent: SCANNER_UA,
        }
    }
}

impl Transport for Prober {
    fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse> {
        let headers: Vec<(String, String)> = request.headers.clone();
        let response = self.session.probe(
            &request.method,
            &request.url,
            &self.profile,
            self.user_agent,
            &headers,
            &request.body,
        );
        // A failed request is `None`, not a fake status: "could not ask" must never
        // become "the provider refused it".
        response.ok().map(|fetched| ProbeResponse {
            status: fetched.status,
            body: fetched.body,
        })
    }
}
