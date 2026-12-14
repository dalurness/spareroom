//! Opt-in prototype recovery API. Only mount on the separate HTTPS recovery
//! application, with ingress rate limits and synthetic account records.
use crate::{
    recovery_catalog::durable::DurableCatalog,
    recovery_flow::Ticket,
    recovery_login::LoginError,
    recovery_warning::{CONSENT_COOKIE, RecoveryWarning, protected},
};
use laravel::{
    axum::{
        Json,
        body::to_bytes,
        extract::Request,
        http::{HeaderMap, HeaderValue, StatusCode, header},
        response::{IntoResponse, Response},
    },
    routing::Router,
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

const READ_COOKIE: &str = "__Host-sr-read";
const MAX_BODY: usize = 512;
const COOKIE_LIMIT: usize = 4096;

#[derive(Clone)]
pub struct RecoveryApi {
    warning: RecoveryWarning,
    catalog: Arc<Mutex<DurableCatalog>>,
}

#[derive(Clone, Copy)]
enum Route {
    Challenge,
    Proof,
    Session,
    Logout,
}

impl RecoveryApi {
    pub fn new(warning: RecoveryWarning, catalog: Arc<Mutex<DurableCatalog>>) -> Self {
        Self { warning, catalog }
    }

    /// Registers the warning routes and prototype auth routes together. It
    /// does not install plaintext credentials, admin paths or object reads.
    pub fn routes(&self, router: &mut Router) {
        self.warning.routes(router);
        for (path, route) in [
            ("/recover/challenge", Route::Challenge),
            ("/recover/proof", Route::Proof),
            ("/recover/session", Route::Session),
            ("/recover/logout", Route::Logout),
        ] {
            let api = self.clone();
            router.post(path, move |request: Request| {
                let api = api.clone();
                async move { protected(api.handle(route, request).await) }
            });
        }
    }

    async fn handle(&self, route: Route, request: Request) -> Response {
        if !self.warning.permits_post(request.headers()) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let consent = cookie(request.headers(), CONSENT_COOKIE);
        let read = cookie(request.headers(), READ_COOKIE);
        let json = if matches!(route, Route::Challenge | Route::Proof) {
            if request
                .headers()
                .get(header::CONTENT_TYPE)
                .is_none_or(|header| header.as_bytes() != b"application/json")
            {
                return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
            }
            let Ok(body) = to_bytes(request.into_body(), MAX_BODY).await else {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            };
            let Ok(json) = serde_json::from_slice::<Value>(&body) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            json
        } else {
            Value::Null
        };
        let Some(now) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|t| t.as_secs())
        else {
            return unavailable();
        };
        let Ok(mut flow) = self.warning.flow.lock() else {
            return unavailable();
        };
        if matches!(route, Route::Logout) {
            for ticket in [consent, read].into_iter().flatten() {
                flow.logout(ticket);
            }
            let mut response = StatusCode::NO_CONTENT.into_response();
            set_cookie(&mut response, CONSENT_COOKIE, None);
            set_cookie(&mut response, READ_COOKIE, None);
            return response;
        }
        let Ok(catalog) = self.catalog.lock() else {
            return unavailable();
        };
        match route {
            Route::Challenge => {
                let Some(ticket) = consent else {
                    return denied();
                };
                let Some(login) = json.get("login").and_then(Value::as_str) else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                if json.as_object().map_or(0, |fields| fields.len()) != 1 || login.len() > 32 {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let start = match flow.start(ticket, login, &*catalog, now) {
                    Ok(start) => start,
                    Err(e) => return failure(e),
                };
                let challenge = start.challenge;
                let id = challenge.flow;
                Json(json!({
                    "sealed_bundle": hex(&start.sealed_bundle),
                    "message": hex(&challenge.message()),
                    "scope": {
                        "cluster": hex(&id.cluster), "account": hex(&id.account),
                        "gatewayOwner": hex(&id.gateway.owner), "gatewayDevice": hex(&id.gateway.device),
                        "flow": hex(&id.id), "revision": challenge.revision.to_string()
                    },
                    "freshness_verified": start.freshness_verified,
                })).into_response()
            }
            Route::Proof => {
                let Some(ticket) = consent else {
                    return denied();
                };
                let (Some(nonce), Some(signature)) = (
                    json.get("nonce").and_then(Value::as_str).and_then(unhex),
                    json.get("signature")
                        .and_then(Value::as_str)
                        .and_then(unhex),
                ) else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                if json.as_object().map_or(0, |fields| fields.len()) != 2 {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                let session = match flow.finish(ticket, nonce, signature, &*catalog, now) {
                    Ok(session) => session,
                    Err(e) => return failure(e),
                };
                if let Some(old) = read {
                    flow.logout(old);
                }
                let mut response = StatusCode::NO_CONTENT.into_response();
                set_cookie(&mut response, CONSENT_COOKIE, None);
                set_cookie(&mut response, READ_COOKIE, Some(session));
                response
            }
            Route::Session => {
                let Some(ticket) = read else {
                    return denied();
                };
                match flow.read(ticket, &*catalog, now) {
                    Ok(_) => Json(json!({ "authenticated": true, "freshness_verified": false }))
                        .into_response(),
                    Err(e) => failure(e),
                }
            }
            Route::Logout => unreachable!("handled without a catalog"),
        }
    }
}

fn denied() -> Response {
    (StatusCode::UNAUTHORIZED, "Recovery authorization denied").into_response()
}

fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Recovery temporarily unavailable",
    )
        .into_response()
}

fn failure(error: LoginError) -> Response {
    match error {
        LoginError::Denied => denied(),
        LoginError::Unavailable => unavailable(),
    }
}

fn hex(input: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(input.len() * 2);
    for &byte in input {
        output.push(DIGITS[usize::from(byte >> 4)] as char);
        output.push(DIGITS[usize::from(byte & 15)] as char);
    }
    output
}

fn unhex<const N: usize>(input: &str) -> Option<[u8; N]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if input.len() != 2 * N {
        return None;
    }
    let mut output = [0; N];
    for (output, chunk) in output.iter_mut().zip(input.as_bytes().as_chunks::<2>().0) {
        *output = (nibble(chunk[0])? << 4) | nibble(chunk[1])?;
    }
    Some(output)
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<Ticket> {
    let mut found = None;
    let mut budget = COOKIE_LIMIT;
    for header in headers.get_all(header::COOKIE) {
        budget = budget.checked_sub(header.as_bytes().len() + 1)?;
        for field in header.to_str().ok()?.split(';') {
            let Some((key, value)) = field.trim().split_once('=') else {
                continue;
            };
            if key == name {
                if found.is_some() {
                    return None;
                }
                found = Some(Ticket::from_cookie_bytes(unhex(value)?));
            }
        }
    }
    found
}

fn set_cookie(response: &mut Response, name: &str, ticket: Option<Ticket>) {
    let (value, age) = ticket.map_or_else(
        || (String::new(), 0),
        |ticket| (hex(&ticket.cookie_bytes()), 600),
    );
    let cookie =
        format!("{name}={value}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}");
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("validated cookie bytes"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recovery_catalog::{Credential, RecoveryRecord},
        recovery_flow::RecoveryFlow,
        recovery_gate::Gateway,
    };
    use laravel::{Application, testing::prelude::*};
    use spareroom_protocol::receipt::{Signer, SigningKey};

    const ORIGIN: &str = "https://recover.test";
    const CLUSTER: [u8; 16] = [1; 16];
    const ACCOUNT: [u8; 16] = [2; 16];

    fn runtime() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
    }

    #[laravel::test(app = runtime)]
    async fn consent_proof_revocation_and_logout_through_laravel(_runtime: Application) {
        let dir = tempfile::tempdir().unwrap();
        let authority = SigningKey::from_bytes(&[3; 32]);
        let owner = SigningKey::from_bytes(&[4; 32]);
        let record = RecoveryRecord {
            cluster: CLUSTER,
            account: ACCOUNT,
            revision: 1,
            login: "demo".into(),
            credential: Some(Credential {
                public: owner.verifying_key(),
                sealed_bundle: vec![5, 6, 7],
            }),
        };
        let mut catalog = DurableCatalog::initialize(
            &dir.path().join("accounts.sqlite"),
            CLUSTER,
            authority.verifying_key(),
        )
        .unwrap();
        catalog
            .ingest(vec![record.clone().sign(&authority).unwrap()])
            .unwrap();
        let catalog = Arc::new(Mutex::new(catalog));
        let flow = RecoveryFlow::new(
            CLUSTER,
            Gateway {
                owner: [8; 16],
                device: [9; 16],
            },
        );
        let warning = RecoveryWarning::new(ORIGIN, Arc::new(Mutex::new(flow))).unwrap();
        let api = RecoveryApi::new(warning, catalog.clone());
        let app = Application::configure()
            .with_routing(move |routing, _| {
                let api = api.clone();
                routing.routes(move |r| api.routes(r));
            })
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create();
        let post = |path: &str| {
            app.post(path)
                .header("host", "recover.test")
                .header("origin", ORIGIN)
        };
        post("/recover/challenge")
            .json(json!({"login":"demo"}))
            .await
            .assert_status(401);
        let consent = post("/recover/consent")
            .await
            .cookie(CONSENT_COOKIE)
            .unwrap();
        let consent = format!("{CONSENT_COOKIE}={consent}");
        post("/recover/challenge")
            .header("cookie", &consent)
            .header("origin", "https://other.test")
            .json(json!({"login":"demo"}))
            .await
            .assert_status(403);
        post("/recover/challenge")
            .header("cookie", &consent)
            .header("content-type", "application/json")
            .body("x".repeat(MAX_BODY + 1))
            .await
            .assert_status(413);
        let start = post("/recover/challenge")
            .header("cookie", &consent)
            .json(json!({"login":"demo"}))
            .await;
        start.assert_ok().assert_header("cache-control", "no-store");
        let challenge = start.json();
        assert_eq!(challenge["sealed_bundle"], "050607");
        assert_eq!(challenge["freshness_verified"], false);
        let message: [u8; 162] = unhex(challenge["message"].as_str().unwrap()).unwrap();
        assert_eq!(&message[34..50], &ACCOUNT);
        let proof = json!({"nonce": hex(&message[114..146]), "signature": hex(&owner.sign(&message).to_bytes())});
        let stranger = post("/recover/consent")
            .await
            .cookie(CONSENT_COOKIE)
            .unwrap();
        post("/recover/proof")
            .header("cookie", format!("{CONSENT_COOKIE}={stranger}"))
            .json(proof.clone())
            .await
            .assert_status(401);
        let finish = post("/recover/proof")
            .header("cookie", &consent)
            .json(proof.clone())
            .await;
        finish
            .assert_status(204)
            .assert_cookie_expired(CONSENT_COOKIE);
        let read = finish.cookie(READ_COOKIE).unwrap();
        let read = format!("{READ_COOKIE}={read}");
        post("/recover/proof")
            .header("cookie", &consent)
            .json(proof.clone())
            .await
            .assert_status(401);
        post("/recover/session")
            .header("cookie", &read)
            .await
            .assert_ok();
        post("/recover/logout")
            .header("cookie", &read)
            .header("origin", "https://other.test")
            .await
            .assert_status(403);
        post("/recover/session")
            .header("cookie", &read)
            .await
            .assert_ok();

        let revoked = RecoveryRecord {
            revision: 2,
            credential: None,
            ..record
        };
        catalog
            .lock()
            .unwrap()
            .ingest(vec![revoked.sign(&authority).unwrap()])
            .unwrap();
        post("/recover/session")
            .header("cookie", &read)
            .await
            .assert_status(401);
        post("/recover/logout")
            .header("cookie", &read)
            .await
            .assert_status(204)
            .assert_cookie_expired(READ_COOKIE)
            .assert_cookie_expired(CONSENT_COOKIE);
    }

    #[test]
    fn cookie_bounds_and_duplicate_values_fail_closed() {
        let mut h = HeaderMap::new();
        let text = format!("{CONSENT_COOKIE}={}", "ab".repeat(32));
        h.insert(header::COOKIE, HeaderValue::from_str(&text).unwrap());
        assert_eq!(
            cookie(&h, CONSENT_COOKIE).unwrap().cookie_bytes(),
            [0xab; 32]
        );
        h.append(header::COOKIE, HeaderValue::from_str(&text).unwrap());
        assert!(cookie(&h, CONSENT_COOKIE).is_none());
        h.remove(header::COOKIE);
        h.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{text}; x={}", "a".repeat(COOKIE_LIMIT))).unwrap(),
        );
        assert!(cookie(&h, CONSENT_COOKIE).is_none());
        assert!(unhex::<2>("aaaB").is_none());
        assert!(unhex::<2>("éé").is_none());
    }
}
