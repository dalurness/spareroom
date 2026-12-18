use super::*;
use history::Account;
use laravel::{
    Application,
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
use spareroom_web::{
    client_limit::{ClientKey, ClientLimiter},
    recovery_catalog::{Credential, RecoveryRecord, durable::DurableCatalog},
    recovery_flow::{RecoveryFlow, Ticket},
    recovery_gate::Gateway,
};
use std::sync::OnceLock;

struct Auth {
    catalogs: Vec<DurableCatalog>,
    flows: [RecoveryFlow; 2],
}
struct App {
    nodes: Nodes,
    home: usize,
    auth: Mutex<Auth>,
    origin: String,
    cookie: String,
    recovery: Option<String>,
    /// Header that the recovery reverse proxy overwrites with the client IP.
    client_header: Option<header::HeaderName>,
    /// Consent limits for the private and public listeners, kept apart so
    /// public traffic cannot lock out the local owner.
    consents: [Mutex<ClientLimiter>; 2],
    job: Mutex<String>,
}
static APP: OnceLock<App> = OnceLock::new();
fn app() -> &'static App {
    APP.get().unwrap()
}
const ACCOUNT: &str = "/state/account.json";
/// Sign-in attempts per client per minute. Each attempt needs a consent.
const CONSENTS_PER_CLIENT: usize = 10;
/// Budget for all clients that no trusted proxy header identifies.
const SHARED_CONSENTS: usize = 60;

pub(super) fn run(nodes: Nodes) -> io::Result<ExitCode> {
    let origin = std::env::var("APP_URL").map_err(|_| invalid())?;
    let port = origin
        .strip_prefix("http://localhost:")
        .ok_or_else(invalid)?;
    if port
        .parse::<u16>()
        .ok()
        .is_none_or(|n| n == 0 || n.to_string() != port)
    {
        return Err(invalid());
    }
    let net = &nodes[0].net;
    let gateway = Gateway {
        owner: net.me.account,
        device: net.me.device,
    };
    let home = net.local.unwrap_or(0);
    enroll::resume(&nodes[home])?;
    let mut catalogs = Vec::new();
    for node in nodes.iter() {
        let path = if net.local.is_some() {
            node.dir.join("catalog.sqlite")
        } else {
            PathBuf::from("/state/catalog.sqlite")
        };
        let open = if path.try_exists()? {
            DurableCatalog::open
        } else {
            DurableCatalog::initialize
        };
        let mut catalog = open(
            &path,
            net.cluster,
            VerifyingKey::from_bytes(&node.source.authority).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        if node.namespace == nodes[home].owner_slot()
            && nodes[home].home()
            && Path::new(ACCOUNT).try_exists()?
        {
            catalog
                .ingest(vec![Account::open()?.signed()?])
                .map_err(|_| invalid())?;
        }
        catalogs.push(catalog);
    }
    let source = nodes[home].home();
    let auth = Mutex::new(Auth {
        catalogs,
        flows: std::array::from_fn(|_| RecoveryFlow::new(net.cluster, gateway)),
    });
    let recovery = std::env::var("RECOVERY_ORIGIN")
        .ok()
        .filter(|s| !s.is_empty());
    if let Some(url) = &recovery {
        if url == &origin || net.local.is_none() {
            return Err(invalid());
        }
        recovery_host(url)?;
    }
    let client_header = match std::env::var("CLIENT_IP_HEADER") {
        Ok(name) if !name.is_empty() => {
            Some(header::HeaderName::try_from(name).map_err(|_| invalid())?)
        }
        _ => None,
    };
    let cookie = format!("__Host-sr-{}-{port}", net.me.name);
    APP.set(App {
        nodes,
        home,
        recovery,
        client_header,
        consents: std::array::from_fn(|_| {
            Mutex::new(ClientLimiter::new(
                60,
                CONSENTS_PER_CLIENT,
                SHARED_CONSENTS,
                4096,
            ))
        }),
        origin,
        cookie,
        auth,
        job: Mutex::new("Idle".into()),
    })
    .map_err(|_| invalid())?;
    if app().recovery.is_some() {
        serve_recovery()?;
    }
    if source {
        health::started(now()?);
        let mut interval = admin::interval()?;
        std::thread::spawn(move || {
            if Path::new(ACCOUNT).exists() {
                start_job();
            }
            let mut last = std::time::Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let Ok(next) = admin::interval() else {
                    continue;
                };
                if interval != next {
                    interval = next;
                    last = std::time::Instant::now();
                }
                if interval != 0 && last.elapsed() >= Duration::from_secs(interval) {
                    if Path::new(ACCOUNT).exists() {
                        start_job();
                    }
                    last = std::time::Instant::now();
                }
            }
        });
    }
    Ok(Application::configure()
        .with_routing(|routing, _| {
            routing.routes(routes);
        })
        .run())
}

pub fn idle() -> bool {
    APP.get()
        .is_none_or(|a| a.job.lock().is_ok_and(|s| *s != "Backing up"))
}
fn start_job() {
    let mut job = app().job.lock().unwrap();
    if admin::reloading() || *job == "Backing up" {
        return;
    }
    *job = "Backing up".into();
    std::thread::spawn(|| {
        let outcome = app().nodes[app().home].backup();
        health::record(outcome.is_ok(), now().unwrap_or(0));
        let result = match outcome {
            Ok(()) => "Complete".to_string(),
            Err(e) => {
                eprintln!("Backup stopped: {e}");
                format!("Backup paused: {e}")
            }
        };
        *app().job.lock().unwrap() = result;
    });
}
fn protected(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

const ASSETS: &[(&str, &str, &str)] = &[
    (
        "/",
        "text/html; charset=utf-8",
        include_str!("../../assets/index.html"),
    ),
    ("/app.css", "text/css", include_str!("../../assets/app.css")),
    (
        "/app.mjs",
        "text/javascript",
        include_str!("../../assets/app.mjs"),
    ),
    (
        "/account.mjs",
        "text/javascript",
        include_str!("../../assets/account.mjs"),
    ),
    (
        "/vendor/sha256.js",
        "text/javascript",
        include_str!("../../assets/vendor/sha256.js"),
    ),
    (
        "/vendor/argon2.js",
        "text/javascript",
        include_str!("../../assets/vendor/argon2.js"),
    ),
    (
        "/recover.mjs",
        "text/javascript",
        include_str!("../../assets/recover.mjs"),
    ),
    (
        "/passphrase.mjs",
        "text/javascript",
        include_str!("../../assets/passphrase.mjs"),
    ),
    (
        "/vault.mjs",
        "text/javascript",
        include_str!("../../assets/vault.mjs"),
    ),
    (
        "/head.mjs",
        "text/javascript",
        include_str!("../../assets/head.mjs"),
    ),
    (
        "/recovery-proof.mjs",
        "text/javascript",
        include_str!("../../assets/recovery-proof.mjs"),
    ),
];
fn asset(mime: &'static str, data: &'static str) -> Response {
    protected(([(header::CONTENT_TYPE, mime)], data).into_response())
}
fn health_facts() -> health::Facts {
    let a = app();
    let node = &a.nodes[a.home];
    let snapshots = node.visible_count();
    let latest_snapshot = node
        .history
        .lock()
        .ok()
        .and_then(|h| h.get(snapshots.checked_sub(1)?).map(|p| p.created))
        .unwrap_or(0);
    health::Facts {
        now: now().unwrap_or(0),
        source: node.home(),
        account: Path::new(ACCOUNT).exists(),
        running: !idle(),
        interval: admin::interval().unwrap_or(0),
        snapshots: snapshots as u64,
        latest_snapshot,
    }
}
fn routes(router: &mut Router) {
    router.get("/healthz", async || "ok");
    router.get("/healthz/backup", async || {
        let (status, text) = match health::check(&health_facts()) {
            Ok(text) => (StatusCode::OK, text),
            Err(text) => (StatusCode::SERVICE_UNAVAILABLE, text),
        };
        protected((status, text).into_response())
    });
    router.get("/metrics", async || {
        protected(
            (
                [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
                health::metrics(&health_facts()),
            )
                .into_response(),
        )
    });
    for &(path, mime, data) in ASSETS {
        router.get(path, move || async move { asset(mime, data) });
    }
    router.get("/manage.mjs", async || {
        asset("text/javascript", include_str!("../../assets/manage.mjs"))
    });
    router.post("/api", |req: Request| api(req, false));
}
fn recovery_host(url: &str) -> io::Result<&str> {
    if let Some(port) = url.strip_prefix("http://localhost:")
        && port
            .parse::<u16>()
            .is_ok_and(|n| n > 0 && n.to_string() == port)
    {
        return Ok(&url[7..]);
    }
    spareroom_web::recovery_warning::RecoveryWarning::authority(url).map_err(|_| invalid())
}
// Only this separate, explicitly enabled listener can be proxied. Never
// infer the listener or trusted origin from forwarded HTTP headers.
fn serve_recovery() -> io::Result<()> {
    use laravel::axum::{
        self,
        routing::{get, post},
    };
    let url = app().recovery.as_deref().ok_or_else(invalid)?;
    let host = recovery_host(url)?;
    let listener = std::net::TcpListener::bind("0.0.0.0:8001")?;
    listener.set_nonblocking(true)?;
    let mut router = axum::Router::new();
    for &(path, mime, data) in ASSETS {
        router = router.route(
            path,
            get(move |h: HeaderMap| async move {
                if !single(&h, header::HOST, host) {
                    return protected(StatusCode::FORBIDDEN.into_response());
                }
                asset(mime, data)
            }),
        );
    }
    let router = router.route("/api", post(|req: Request| api(req, true)));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::spawn(move || {
        if let Err(error) = runtime.block_on(async {
            axum::serve(tokio::net::TcpListener::from_std(listener)?, router).await
        }) {
            eprintln!("Recovery gateway stopped: {error}")
        }
    });
    Ok(())
}

fn single(h: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    let mut values = h.get_all(name).iter();
    values
        .next()
        .is_some_and(|v| v.as_bytes() == expected.as_bytes())
        && values.next().is_none()
}
async fn api(req: Request, public: bool) -> Response {
    let (parts, body) = req.into_parts();
    let h = parts.headers;
    let origin = if public {
        app().recovery.as_deref().unwrap()
    } else {
        &app().origin
    };
    let host = origin.split_once("://").unwrap().1;
    if !single(&h, header::HOST, host)
        || !single(&h, header::ORIGIN, origin)
        || !single(&h, header::CONTENT_TYPE, "application/json")
    {
        return protected(StatusCode::FORBIDDEN.into_response());
    }
    let Ok(data) = to_bytes(body, if public { 40000 } else { 2 * 1024 * 1024 }).await else {
        return protected(StatusCode::PAYLOAD_TOO_LARGE.into_response());
    };
    let Ok(input) = serde_json::from_slice::<Value>(&data) else {
        return protected(StatusCode::BAD_REQUEST.into_response());
    };
    if data.len() > 40000 && input["op"] != "admin" {
        return protected(StatusCode::PAYLOAD_TOO_LARGE.into_response());
    }
    if public
        && !matches!(
            input["op"].as_str(),
            Some(
                "consent"
                    | "start"
                    | "finish"
                    | "logout"
                    | "status"
                    | "index"
                    | "object"
                    | "devices"
            )
        )
    {
        return protected(StatusCode::FORBIDDEN.into_response());
    }
    if input["op"] == "consent" {
        // Only the public listener sits behind a proxy that can name clients.
        let key = match &app().client_header {
            Some(name) if public => {
                let mut values = h.get_all(name).iter();
                match (values.next(), values.next()) {
                    (Some(v), None) => ClientKey::from_header(v.to_str().ok()),
                    _ => ClientKey::Shared,
                }
            }
            _ => ClientKey::Shared,
        };
        let allowed = now().is_ok_and(|t| {
            app().consents[usize::from(public)]
                .lock()
                .is_ok_and(|mut limit| limit.allow(&key, t))
        });
        if !allowed {
            return protected(StatusCode::TOO_MANY_REQUESTS.into_response());
        }
    }
    // Bound concurrent blocking disk, peer and authentication operations.
    static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let Ok(permit) = PERMITS.try_acquire() else {
        return protected(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        dispatch(&h, input, public)
    })
    .await;
    protected(match result {
        Ok(Ok(response)) => response,
        _ => StatusCode::FORBIDDEN.into_response(),
    })
}

fn cookie_name(public: bool) -> String {
    if public {
        format!("{}-read", app().cookie)
    } else {
        app().cookie.clone()
    }
}
fn cookie(h: &HeaderMap, public: bool) -> io::Result<Ticket> {
    let mut values = h
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|s| s.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .filter(|(name, _)| *name == cookie_name(public));
    let token = values.next().ok_or_else(invalid)?.1;
    if values.next().is_some() {
        return Err(invalid());
    }
    Ok(Ticket::from_cookie_bytes(fixed(token)?))
}
fn reply(public: bool, value: Value, ticket: Option<Ticket>, ttl: u64) -> io::Result<Response> {
    let mut response = Json(value).into_response();
    let token = ticket.map(|t| hex(&t.cookie_bytes())).unwrap_or_default();
    let cookie = format!(
        "{}={token}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Strict; Secure",
        cookie_name(public)
    );
    response
        .headers_mut()
        .insert(header::SET_COOKIE, cookie.parse().map_err(|_| invalid())?);
    Ok(response)
}

fn dispatch(headers: &HeaderMap, input: Value, public: bool) -> io::Result<Response> {
    let a = app();
    let surface = usize::from(public);
    let home = &a.nodes[a.home];
    let net = &home.net;
    let text = |key: &str| input[key].as_str().ok_or_else(invalid);
    let op = text("op")?;
    let setup = !public
        && home.home()
        && Path::new("/state/setup").try_exists()?
        && !Path::new(ACCOUNT).try_exists()?;
    if op == "consent" {
        let identity = json!({"setup":setup,"replicaCount":net.members.len(),"multi":net.local.is_some(),
            "login":if setup && net.local.is_some(){Some(&net.me.name)}else{None},
            "cluster":hex(&net.cluster),"gatewayOwner":hex(&net.me.account),"device":hex(&net.me.device),"roster":net.revision});
        let mut auth = a.auth.lock().map_err(|_| invalid())?;
        if let Ok(old) = cookie(headers, public) {
            auth.flows[surface].logout(old)
        }
        let ticket = auth.flows[surface]
            .accept_warning(now()?)
            .map_err(|_| invalid())?;
        return reply(public, identity, Some(ticket), 120);
    }
    let token = cookie(headers, public)?;
    if op == "logout" {
        a.auth.lock().map_err(|_| invalid())?.flows[surface].logout(token);
        return reply(public, json!({}), None, 0);
    }
    let slot = match op {
        "setup" => a.home,
        "start" => {
            if !a.auth.lock().map_err(|_| invalid())?.flows[surface].awaiting_lookup(token, now()?)
            {
                return Err(invalid());
            }
            let login = text("login")?;
            if net.local.is_some() {
                a.nodes
                    .iter()
                    .position(|n| n.source.name == login && n.owner_slot() == n.namespace)
                    .unwrap_or(a.home)
            } else {
                0
            }
        }
        _ => {
            let account = a.auth.lock().map_err(|_| invalid())?.flows[surface]
                .bound_account(token)
                .ok_or_else(invalid)?;
            a.nodes
                .iter()
                .position(|n| n.scope.account == account && n.owner_slot() == n.namespace)
                .ok_or_else(invalid)?
        }
    };
    let owner = &a.nodes[slot];
    let selected = if op == "setup" {
        slot
    } else if let Some(id) = input.get("device") {
        let id = fixed::<16>(id.as_str().ok_or_else(invalid)?)?;
        a.nodes
            .iter()
            .position(|n| n.scope.source == id && n.owner_slot() == slot)
            .ok_or_else(invalid)?
    } else if home.owner_slot() == slot && !public {
        a.home
    } else {
        slot
    };
    let node = &a.nodes[selected];
    let scope = node.scope;
    let source = node.home();
    if op == "start" && !owner.home() {
        owner.sync()?;
        if let Ok(latest) = owner.page(owner.count() as u64) {
            let record = latest.index.account.signed()?;
            a.auth.lock().map_err(|_| invalid())?.catalogs[slot]
                .ingest(vec![record])
                .map_err(|_| invalid())?;
        }
    }
    if matches!(op, "start" | "rotate" | "pair") {
        rotation::refresh(owner)?;
    }
    let mut auth = a.auth.lock().map_err(|_| invalid())?;
    let Auth { flows, catalogs } = &mut *auth;
    let flow = &mut flows[surface];
    let catalog = &mut catalogs[slot];
    let time = now()?;
    if op == "setup" && setup && flow.awaiting_lookup(token, time) {
        let _guard = admin::exclusive()?;
        if net.local.is_some()
            && (text("login")? != net.me.name || Path::new("/state/next-edit").try_exists()?)
        {
            return Err(invalid());
        }
        let code = fs::read_to_string("/state/setup")?;
        if code.trim() != text("code")? || Path::new(ACCOUNT).try_exists()? {
            return Err(invalid());
        }
        let wrapping = text("wrappingKey")?.to_owned();
        history::wrap(&fixed::<65>(&wrapping)?, &[0; 32], &[0; 32])?;
        let record = RecoveryRecord {
            cluster: scope.cluster,
            account: scope.account,
            revision: 1,
            login: text("login")?.into(),
            credential: Some(Credential {
                public: VerifyingKey::from_bytes(&fixed(text("publicKey")?)?)
                    .map_err(|_| invalid())?,
                sealed_bundle: decode(text("bundle")?)?,
            }),
        }
        .sign(&SigningKey::from_bytes(&read("/state/authority")?))
        .map_err(|_| invalid())?;
        let account = Account {
            record: hex(&record.encode().map_err(|_| invalid())?),
            wrapping,
        };
        install(Path::new(ACCOUNT), &serde_json::to_vec(&account)?)?;
        catalog.ingest(vec![record]).map_err(|_| invalid())?;
        fs::remove_file("/state/setup")?;
        fs::remove_file("/state/authority")?;
        start_job();
        return Ok(Json(json!({})).into_response());
    }
    let current = rotation::view(owner, catalog)?;
    if op == "start" {
        let start = flow
            .start(token, text("login")?, &current, time)
            .map_err(|_| invalid())?;
        let challenge = start.challenge;
        return Ok(Json(json!({"owner":hex(&scope.account),"source":hex(&scope.source),"publicKey":hex(&node.source.signing),
            "revision":challenge.revision,"role":if source && !public{"source"}else{"recovery"},"bundle":hex(&start.sealed_bundle),"message":hex(&challenge.message()),"flow":hex(&challenge.flow.id)})).into_response());
    }
    if op == "finish" {
        let session = flow
            .finish(
                token,
                fixed(text("nonce")?)?,
                fixed(text("signature")?)?,
                &current,
                time,
            )
            .map_err(|_| invalid())?;
        return reply(public, json!({}), Some(session), 600);
    }
    let session = flow.read(token, &current, time).map_err(|_| invalid())?;
    if session.account != scope.account || session.cluster != scope.cluster {
        return Err(invalid());
    }
    if op == "pair" && setup && net.local.is_some() && !source {
        let key = current.owner_key()?;
        drop(auth);
        enroll::pair(home, owner, &input, key)?;
        return reply(public, json!({}), None, 0);
    }
    if op == "devices" {
        let devices:Vec<_>=a.nodes.iter().filter(|n|n.owner_slot()==slot).map(|n|json!({
            "name":n.source.name,"source":hex(&n.scope.source),"publicKey":hex(&n.source.signing),
            "retired":net.retired.contains(&n.namespace),"local":!public && n.home()
        })).collect();
        return Ok(Json(json!(devices)).into_response());
    }
    if op == "rotate" && source && !public && net.local.is_some() {
        let _guard = admin::exclusive()?;
        if retention::scheduled() {
            return Err(io::Error::other(
                "Finish or cancel expiration before rotating credentials.",
            ));
        }
        let prepared = current.prepare(node, serde_json::from_value(input["change"].clone())?)?;
        drop(auth);
        return Ok(match prepared.commit(node) {
            Ok(copies) => reply(public, json!({"copies":copies}), None, 0)?,
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        });
    }
    if op == "admin" && input["action"] == "expire" && !public && source && net.local.is_some() {
        let _guard = admin::exclusive()?;
        let result = retention::schedule(node, &input, current.owner_key()?);
        return Ok(match result {
            Ok(()) => Json(json!({})).into_response(),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":e.to_string()})),
            )
                .into_response(),
        });
    }
    drop(auth);
    if op == "admin" && !public && source && net.local.is_some() {
        return Ok(admin_response(Some(node), &input));
    }
    match op {
        "backup" if source && !public => {
            start_job();
            Ok(Json(json!({})).into_response())
        }
        "status" => {
            if !source {
                node.sync()?;
            }
            let workers: Vec<_> = if public || !source && net.local.is_some() {
                vec![]
            } else {
                node.workers().map(|slot| node.status(slot).ok()).collect()
            };
            let peers: Vec<_> = net
                .members
                .iter()
                .take(workers.len())
                .enumerate()
                .map(|(i, m)| {
                    json!({
                        "name":m.name,"zone":if m.zone.is_empty(){&m.name}else{&m.zone},
                        "voter":net.voters.contains(&i),"eligible":node.eligible(i),
                        "retired":net.retired.contains(&i),"local":net.local==Some(i)
                    })
                })
                .collect();
            let job = if source && !public {
                a.job.lock().unwrap().clone()
            } else {
                "Read-only recovery".to_string()
            };
            if !source {
                let _ = retention::refresh(node);
            }
            let expired = retention::expired(node);
            let count = node.visible_count();
            let history = node.history.lock().unwrap();
            let pages: Vec<_> = history
                .iter()
                .take(count)
                .map(|p| {
                    json!({
                        "head":p.head,
                        "created":p.created,
                        "logical":p.logical,
                        "skipped":p.skipped,
                    })
                })
                .collect();
            Ok(Json(
                json!({"expired":expired,"pages":pages,"job":job,"workers":workers,"peers":peers}),
            )
            .into_response())
        }
        "index" | "object" => {
            let seq = input["seq"].as_u64().ok_or_else(invalid)?;
            if seq <= retention::expired(node) || seq > node.visible_count() as u64 {
                return Err(invalid());
            }
            let page = node.page(seq)?;
            if op == "index" {
                let deps: Vec<_> = page
                    .index
                    .dependencies
                    .iter()
                    .map(|o| json!({"id":o.id,"kind":o.kind,"bytes":o.bytes}))
                    .collect();
                return Ok(
                    Json(json!({"dependencies":deps,"wrapped":page.index.wrapped})).into_response(),
                );
            }
            let obj = page.object(text("id")?)?;
            if input["kind"].as_u64() != Some(obj.kind as u64) {
                return Err(invalid());
            }
            let attempt = input["attempt"].as_u64().ok_or_else(invalid)? as usize;
            match node.fetch(seq, obj, attempt) {
                Ok(data) => Ok(data.into_response()),
                Err(_) => Ok(StatusCode::SERVICE_UNAVAILABLE.into_response()),
            }
        }
        _ => Err(invalid()),
    }
}

fn admin_response(node: Option<&Node>, input: &Value) -> Response {
    match admin::operate(node, input) {
        Ok(value) => Json(value).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":e.to_string()})),
        )
            .into_response(),
    }
}
pub fn wizard() -> io::Result<ExitCode> {
    let code = std::env::var("SPAREROOM_SETUP_CODE").map_err(|_| invalid())?;
    if !(24..=128).contains(&code.len())
        || !code.bytes().all(|b| b.is_ascii_graphic())
        || Path::new("/state/roster.json").try_exists()?
        || Path::new(ACCOUNT).try_exists()?
    {
        return Err(io::Error::other(
            "Setup requires a fresh host and a unique 24–128 character installation code",
        ));
    }
    if Path::new("/state/role").try_exists()?
        && (fs::read_to_string("/state/role")? != "host"
            || fs::read_to_string("/state/setup")?.trim() != code)
    {
        return Err(invalid());
    }
    let origin = std::env::var("APP_URL").map_err(|_| invalid())?;
    let port = origin
        .strip_prefix("http://localhost:")
        .ok_or_else(invalid)?
        .parse::<u16>()
        .map_err(|_| invalid())?;
    if port == 0 || origin != format!("http://localhost:{port}") {
        return Err(invalid());
    }
    Ok(Application::configure()
        .with_routing(|routes, _| {
            routes.routes(|r| {
                r.get("/healthz", async || "setup");
                r.get("/", async || {
                    asset(
                        "text/html; charset=utf-8",
                        include_str!("../../assets/setup.html"),
                    )
                });
                r.get("/manage.mjs", async || {
                    asset("text/javascript", include_str!("../../assets/manage.mjs"))
                });
                r.get("/app.css", async || {
                    asset("text/css", include_str!("../../assets/app.css"))
                });
                r.post("/setup", setup_request);
            });
        })
        .run())
}
async fn setup_request(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let origin = std::env::var("APP_URL").unwrap();
    let h = &parts.headers;
    let denied = || protected(StatusCode::FORBIDDEN.into_response());
    if !single(h, header::HOST, &origin[7..])
        || !single(h, header::ORIGIN, &origin)
        || !single(h, header::CONTENT_TYPE, "application/json")
    {
        return denied();
    }
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let Ok(_permit) = LIMIT.try_acquire() else {
        return denied();
    };
    let Ok(bytes) = to_bytes(body, 2 * 1024 * 1024).await else {
        return denied();
    };
    let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) else {
        return denied();
    };
    let Some(input) = v.as_object_mut() else {
        return denied();
    };
    let supplied = input
        .remove("code")
        .and_then(|v| v.as_str().map(str::to_owned));
    if !setup_code_matches(
        supplied.as_deref(),
        std::env::var("SPAREROOM_SETUP_CODE").ok().as_deref(),
    ) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return denied();
    }
    protected(
        tokio::task::spawn_blocking(move || admin_response(None, &v))
            .await
            .unwrap_or_else(|_| denied()),
    )
}

/// Compare fixed-size digests so response timing reveals nothing about how
/// much of the installation code matched.
fn setup_code_matches(supplied: Option<&str>, expected: Option<&str>) -> bool {
    use sha2::{Digest, Sha256};
    let (Some(supplied), Some(expected)) = (supplied, expected) else {
        return false;
    };
    let a = Sha256::digest(supplied.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}
