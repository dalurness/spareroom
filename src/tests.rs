use super::*;

#[test]
fn receiver_accounts_for_inflight_bytes_expiry_and_retries() {
    let mut s = Cluster::default();
    s.add(0, Account(0), 0, 0);
    s.add(1, Account(1), 100, 100);
    let a = Object(0, 1);
    let b = Object(0, 2);
    s.sizes.extend([(a, 45), (b, 41)]);
    let first = s.reserve(1, a).unwrap();
    assert_eq!(s.reserve(1, a), Some(first));
    assert_eq!(s.reserve(1, b), None);
    s.advance(60);
    assert_eq!(s.finish(1, first), None);
    let token = s.reserve(1, b).unwrap();
    let receipt = s.finish(1, token).unwrap();
    assert_eq!(s.finish(1, token), Some(receipt));
    assert_eq!(s.devices[&1].used, 41);
    s.set_quota(1, 20);
    assert_eq!(s.reserve(1, a), None);
    assert_eq!(s.receipt(1, b), Some(receipt));
}

#[test]
fn quota_and_zone_changes_invalidate_grants() {
    let mut s = Cluster::default();
    s.add(0, Account(0), 0, 0);
    s.add(1, Account(1), 80, 100);
    let a = Object(0, 1);
    s.sizes.insert(a, 50);
    let first = s.reserve(1, a).unwrap();
    s.set_quota(1, 40);
    assert_eq!(s.finish(1, first), None);
    assert_eq!(s.reserve(1, a), None);
    s.set_quota(1, 80);
    let next = s.reserve(1, a).unwrap();
    s.set_zone(1, Some(Zone::Shared(3)));
    assert_eq!(s.finish(1, next), None);
    s.upload(a, 50);
    assert_eq!(s.receipt(1, a).unwrap().revision, 1);
}
