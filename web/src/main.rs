use std::process::ExitCode;

use laravel::{Application, axum::response::Html, foundation::ApplicationBuilder, routing::Router};
use spareroom_sim::{Account, Cluster, Object};

fn main() -> ExitCode {
    configure().run()
}

fn configure() -> ApplicationBuilder {
    Application::configure().with_routing(|routing, _| {
        routing.routes(web);
    })
}

fn web(router: &mut Router) {
    router.get("/", status);
    router.get("/healthz", async || "ok");
}

async fn status() -> Html<String> {
    let (coverage, target) = simulated_coverage();
    Html(format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">\
         <title>SpareRoom prototype</title><main><h1>SpareRoom</h1>\
         <p>Simulation only. This process does not protect your files.</p>\
         <dl><dt>Simulated remote zones</dt><dd>{coverage} of {target}</dd></dl>\
         </main></html>"
    ))
}

fn simulated_coverage() -> (usize, usize) {
    const TARGET: usize = 2;
    let mut cluster = Cluster::default();
    cluster.add(0, Account(0), 0, 100);
    cluster.add(1, Account(1), 50, 100);
    cluster.add(2, Account(2), 50, 100);

    let object = Object(0, 1);
    cluster.upload(object, 20);
    (cluster.coverage(object), TARGET)
}

#[cfg(test)]
mod tests {
    use super::*;
    use laravel::testing::prelude::*;

    fn app() -> Application {
        configure().for_testing(env!("CARGO_MANIFEST_DIR")).create()
    }

    #[laravel::test(app = app)]
    async fn status_shows_simulated_coverage(app: Application) {
        app.get("/")
            .await
            .assert_ok()
            .assert_see("Simulation only")
            .assert_see("2 of 2");
    }

    #[laravel::test(app = app)]
    async fn health_endpoint_reports_liveness_not_backup_readiness(app: Application) {
        app.get("/healthz").await.assert_ok().assert_see("ok");
        app.get("/objects/example").await.assert_not_found();
    }
}
