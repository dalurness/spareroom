use spareroom_protocol::head::{Head, Scope};
use spareroom_protocol::receipt::SigningKey;
use spareroom_web::snapshot::{capture, hex};
use std::{fs, io, path::PathBuf};

// Synthetic cross-language fixture only. The temporary index contains a
// plaintext root key and must never be used as a recovery record.
fn main() -> io::Result<()> {
    let base = PathBuf::from(std::env::args_os().nth(1).expect("new test directory"));
    fs::create_dir(&base)?;
    let input = base.join("input");
    let output = base.join("output");
    fs::create_dir(&input)?;
    fs::create_dir(&output)?;
    fs::create_dir(input.join("empty"))?;
    fs::create_dir(input.join("nested"))?;
    fs::write(input.join("nested/hello.txt"), b"hello from SpareRoom")?;
    fs::write(input.join("big.bin"), vec![7u8; 4 * 1024 * 1024 + 1])?;
    fs::write(input.join("zero"), [])?;
    let scope = Scope {
        cluster: [1; 16],
        account: [2; 16],
        source: [3; 16],
    };
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    let key = SigningKey::from_bytes(&seed);
    let candidate = capture(&input, scope, None, &key, |dep, bytes| {
        fs::write(output.join(hex(&dep.id)), bytes)
    })?;
    let verified = Head::verify(
        &candidate.signed,
        scope,
        &key.verifying_key(),
        candidate.dependencies.iter().copied(),
    )
    .map_err(io::Error::other)?;
    verified.check_after(None).map_err(io::Error::other)?;
    assert_eq!(verified.head().root, candidate.root.id);
    fs::remove_dir_all(&input)?;
    let dependencies: Vec<_> = candidate
        .dependencies
        .iter()
        .map(|dep| {
            serde_json::json!({
                "id":hex(&dep.id),"kind":dep.kind as u8,"bytes":dep.bytes
            })
        })
        .collect();
    let index = serde_json::json!({
        "cluster":hex(&scope.cluster),
        "owner":hex(&scope.account),
        "source":hex(&scope.source),
        "publicKey":hex(&key.verifying_key().to_bytes()),
        "head":hex(&candidate.signed),
        "dependencies":dependencies,
        "root":{"id":hex(&candidate.root.id),"key":hex(&candidate.root.key)}
    });
    fs::write(output.join("index.json"), index.to_string())
}
