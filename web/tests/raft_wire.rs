//! RUSTSEC-2024-0437 reports unbounded recursion when protobuf skips nested
//! groups. Peers and the on-disk block store feed bytes to `raft` messages
//! parsed by protobuf 2.28. Its `skip_group` loops instead of recursing and
//! rejects a nested start group, and raft's schema has no recursive message
//! types. This pins that behavior so a dependency change cannot regress it.
use protobuf::Message as _;
use raft::eraftpb::{Entry, HardState, Message};

fn nested_groups(depth: usize) -> Vec<u8> {
    // Unknown field 99, wire type 3 (start group), repeated `depth` times.
    let key: u32 = (99 << 3) | 3;
    let tag = [(key & 0x7f) as u8 | 0x80, (key >> 7) as u8];
    tag.repeat(depth)
}

fn in_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .expect("parsing must not overflow a 128 KiB stack");
}

#[test]
fn deeply_nested_unknown_groups_are_rejected_without_recursion() {
    in_small_stack(|| {
        let wire = nested_groups(500_000);
        assert!(Message::parse_from_bytes(&wire).is_err());
        assert!(Entry::parse_from_bytes(&wire).is_err());
        assert!(HardState::parse_from_bytes(&wire).is_err());
    });
}
