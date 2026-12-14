// Compare adapters, not storage, networking, or cryptography.
use axum::{
    body::{Body, Bytes},
    http::{Response, header},
    response::Html,
};
#[cfg(feature = "laravel-app")]
use laravel::axum;
use std::convert::Infallible;

async fn shell() -> Html<&'static str> {
    Html(include_str!("../../../web/assets/index.html"))
}

async fn object() -> Response<Body> {
    let block = Bytes::from_static(&[0x5a; 65536]);
    let chunks = (0..64).map(move |_| Ok::<_, Infallible>(block.clone()));
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap()
}

async fn events() -> Response<Body> {
    let bytes = Bytes::from_static(b"event: progress\ndata: 42\n\n");
    let frames = (0..128).map(move |_| Ok::<_, Infallible>(bytes.clone()));
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(futures_util::stream::iter(frames)))
        .unwrap()
}

#[cfg(feature = "laravel-app")]
fn main() -> std::process::ExitCode {
    laravel::Application::configure()
        .with_routing(|routing, _| {
            routing.routes(|router| {
                router.get("/", shell);
                router.get("/object", object);
                router.get("/events", events);
            });
        })
        .run()
}

#[cfg(not(feature = "laravel-app"))]
fn main() -> std::io::Result<()> {
    use axum::{Router, routing::get};
    let address = std::env::var("SERVER_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port = std::env::var("SERVER_PORT").unwrap_or_else(|_| "8139".into());
    tokio::runtime::Runtime::new()?.block_on(async {
        let server = tokio::net::TcpListener::bind(format!("{address}:{port}")).await?;
        let router = Router::new()
            .route("/", get(shell))
            .route("/object", get(object))
            .route("/events", get(events));
        axum::serve(server, router).await
    })
}
