//! Laravel adapter for the warning and explicit consent only. Mount this on
//! a dedicated recovery app, not the prototype/admin router.
use crate::recovery_flow::RecoveryFlow;
use laravel::{
    axum::{
        http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
        response::{Html, IntoResponse, Response},
    },
    routing::Router,
};
use std::{
    fmt::Write,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const CONSENT_COOKIE: &str = "__Host-sr-consent";
const CSP: &str = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

#[derive(Clone)]
pub struct RecoveryWarning {
    origin: String,
    authority: String,
    pub(crate) flow: Arc<Mutex<RecoveryFlow>>,
}

#[derive(Debug)]
pub struct InvalidOrigin;

impl RecoveryWarning {
    /// Accepts a canonical HTTPS DNS origin, with an optional nondefault port.
    /// TLS termination must preserve Host, and only this dedicated recovery
    /// router may be exposed there. Forwarded headers are not trusted.
    pub fn new(origin: &str, flow: Arc<Mutex<RecoveryFlow>>) -> Result<Self, InvalidOrigin> {
        let authority = Self::authority(origin)?;
        Ok(Self {
            origin: origin.into(),
            authority: authority.into(),
            flow,
        })
    }

    pub fn authority(origin: &str) -> Result<&str, InvalidOrigin> {
        let authority = origin.strip_prefix("https://").ok_or(InvalidOrigin)?;
        let host = if let Some((host, port)) = authority.split_once(':') {
            let numeric: u16 = port.parse().map_err(|_| InvalidOrigin)?;
            if numeric == 0 || numeric == 443 || numeric.to_string() != port {
                return Err(InvalidOrigin);
            }
            host
        } else {
            authority
        };
        if host.len() > 253
            || !host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(InvalidOrigin);
        }
        Ok(authority)
    }

    pub fn routes(&self, router: &mut Router) {
        let warning = self.clone();
        router.get("/recover", move |headers: HeaderMap| {
            let warning = warning.clone();
            async move { warning.show(&headers) }
        });
        let warning = self.clone();
        router.post("/recover/consent", move |headers: HeaderMap| {
            let warning = warning.clone();
            async move {
                warning.accept(&headers, || {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .map(|t| t.as_secs())
                })
            }
        });
    }

    pub(crate) fn permits_post(&self, headers: &HeaderMap) -> bool {
        single(headers, header::HOST, &self.authority)
            && single(headers, header::ORIGIN, &self.origin)
    }

    fn show(&self, headers: &HeaderMap) -> Response {
        if !single(headers, header::HOST, &self.authority) {
            return protected(StatusCode::FORBIDDEN.into_response());
        }
        protected(Html(format!(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <title>SpareRoom recovery</title><main><h1>Before you sign in</h1>\
             <p>Recovery gateway: <strong>{}</strong></p>\
             <p>You are signing in through another server. Its operator or someone who compromised it \
             could change this page and capture your passphrase or files. Continue only if you trust \
             the operator, the domain and this computer.</p>\
             <p>This gateway cannot yet verify that its recovery records are current.</p>\
             <form method=\"post\" action=\"/recover/consent\">\
             <button>I understand. Continue</button></form></main></html>",
            self.origin
        )).into_response())
    }

    fn accept(&self, headers: &HeaderMap, clock: impl FnOnce() -> Option<u64>) -> Response {
        if !self.permits_post(headers) {
            return protected(StatusCode::FORBIDDEN.into_response());
        }
        let cookie = (|| {
            let now = clock()?;
            let ticket = self.flow.lock().ok()?.accept_warning(now).ok()?;
            let mut cookie = format!("{CONSENT_COOKIE}=");
            for b in ticket.cookie_bytes() {
                write!(cookie, "{b:02x}").ok()?;
            }
            cookie.push_str("; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=120");
            HeaderValue::from_str(&cookie).ok()
        })();
        let Some(cookie) = cookie else {
            return protected(StatusCode::SERVICE_UNAVAILABLE.into_response());
        };
        let mut response = Html(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
             <title>SpareRoom recovery</title><main><h1>Warning acknowledged</h1>\
             <p>Browser sign-in is not enabled in this prototype.</p></main></html>",
        )
        .into_response();
        response.headers_mut().insert(header::SET_COOKIE, cookie);
        protected(response)
    }
}

fn single(headers: &HeaderMap, name: HeaderName, value: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    values
        .next()
        .is_some_and(|header| header.as_bytes() == value.as_bytes())
        && values.next().is_none()
}

pub(crate) fn protected(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_gate::Gateway;
    use laravel::{Application, testing::prelude::*};

    const ORIGIN: &str = "https://recover.test";
    fn warning() -> RecoveryWarning {
        RecoveryWarning::new(
            ORIGIN,
            Arc::new(Mutex::new(RecoveryFlow::new(
                [1; 16],
                Gateway {
                    owner: [2; 16],
                    device: [3; 16],
                },
            ))),
        )
        .unwrap()
    }

    fn app() -> Application {
        Application::configure()
            .with_routing(|routing, _| {
                routing.routes(|router| warning().routes(router));
            })
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
    }

    #[laravel::test(app = app)]
    async fn routes_do_not_expose_admin_or_unapproved_recovery(app: Application) {
        app.get("/").await.assert_not_found();
        app.get("/recover/consent").await.assert_status(405);
        app.get("/recover")
            .await
            .assert_status(403)
            .assert_header("cache-control", "no-store");
    }

    #[laravel::test(app = app)]
    async fn warning_precedes_consent_through_laravel(app: Application) {
        app.get("/recover")
            .header("host", "recover.test")
            .await
            .assert_ok()
            .assert_see(ORIGIN)
            .assert_see("capture your passphrase")
            .assert_dont_see_html("<input")
            .assert_cookie_missing(CONSENT_COOKIE);
        app.post("/recover/consent")
            .header("host", "recover.test")
            .header("origin", "https://other.test")
            .await
            .assert_status(403)
            .assert_cookie_missing(CONSENT_COOKIE);
        app.post("/recover/consent")
            .header("host", "recover.test")
            .header("origin", ORIGIN)
            .await
            .assert_ok()
            .assert_cookie_present(CONSENT_COOKIE)
            .assert_header_contains("set-cookie", "Secure; HttpOnly; SameSite=Strict")
            .assert_see("Browser sign-in is not enabled");
    }

    #[test]
    fn exact_origin_and_host_are_required_for_cookie() {
        let w = warning();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("recover.test"));
        assert_eq!(w.show(&headers).status(), StatusCode::OK);
        assert!(w.show(&headers).headers().get(header::SET_COOKIE).is_none());
        assert_eq!(
            w.accept(&headers, || Some(1)).status(),
            StatusCode::FORBIDDEN
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://other.test"),
        );
        assert_eq!(
            w.accept(&headers, || Some(1)).status(),
            StatusCode::FORBIDDEN
        );
        headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
        let response = w.accept(&headers, || Some(1));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_SECURITY_POLICY], CSP);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        let (token, flags) = cookie.split_once(';').unwrap();
        assert!(token.starts_with("__Host-sr-consent="));
        assert_eq!(token.len(), CONSENT_COOKIE.len() + 1 + 64);
        assert_eq!(
            flags,
            " Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=120"
        );
        headers.append(header::ORIGIN, HeaderValue::from_static(ORIGIN));
        assert_eq!(
            w.accept(&headers, || Some(1)).status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn reject_noncanonical_or_markup_bearing_origin() {
        let w = warning();
        for bad in [
            "http://recover.test",
            "https://recover.test/",
            "https://recover.test:443",
            "https://Recover.test",
            "https://recover.test<",
            "https://a..test",
            "https://example.test@evil.test",
            "https://recover.test:0444",
        ] {
            assert!(RecoveryWarning::new(bad, w.flow.clone()).is_err());
        }
        assert!(RecoveryWarning::new("https://recover.test:9443", w.flow).is_ok());
    }
}
