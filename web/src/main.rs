#[cfg(target_os = "linux")]
mod node;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    node::run().unwrap_or_else(|error| {
        eprintln!("Cannot start SpareRoom: {error}");
        std::process::ExitCode::FAILURE
    })
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("SpareRoom requires Linux mount and storage semantics. Run with Docker Compose.");
    std::process::exit(1);
}
