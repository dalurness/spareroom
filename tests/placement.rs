use spareroom_sim::*;

#[test]
fn same_owner_defaults_to_one_zone() {
    let mut sim = Cluster::default();
    sim.add(0, Account(0), 50, 100);
    sim.add(1, Account(1), 50, 100);
    sim.add(2, Account(1), 50, 100);
    sim.add(3, Account(0), 50, 100);
    let a = Object(0, 1);
    sim.upload(a, 20);
    assert_eq!(sim.coverage(a), 1);
    let first = if sim.receipt(1, a).is_some() { 1 } else { 2 };
    let other = 3 - first;
    sim.set_zone(3, Some(Zone::Shared(7)));
    assert_eq!(sim.repair(), [(a, first, 3)]);
    let original = sim.receipt(3, a).unwrap();
    sim.set_zone(first, Some(Zone::Shared(7)));
    assert_eq!(sim.coverage(a), 1);
    assert_eq!(sim.repair(), [(a, first, other)]);
    sim.set_zone(3, None);
    sim.set_zone(0, Some(Zone::Default(Account(1))));
    assert_eq!(sim.coverage(a), 2);
    sim.set_zone(first, None);
    assert_eq!(sim.coverage(a), 1);
    assert_eq!(sim.receipt(3, a), Some(original));
}

const GB: u64 = 1_000_000_000;
const A: Object = Object(0, 1);
const B: Object = Object(0, 2);
const C: Object = Object(0, 3);

fn outage(ryan_gb: u64) -> Cluster {
    let mut s = Cluster::default();
    for (id, quota) in [(0, 0), (1, 60), (2, 60), (3, ryan_gb)] {
        s.add(id, Account(id), quota * GB, 100 * GB);
    }
    // Seed Alex + Jake, Jake + Ryan, Alex + Ryan respectively.
    s.set_online(3, false);
    s.upload(A, 20 * GB);
    s.set_online(3, true);
    s.set_online(1, false);
    s.upload(B, 20 * GB);
    s.set_online(1, true);
    s.set_online(2, false);
    s.upload(C, 20 * GB);
    s.set_online(0, false);
    assert_eq!([A, B, C].map(|o| s.coverage(o)), [1, 1, 2]);
    s
}

#[test]
fn repair_60gb_and_keep_excess_on_return() {
    let mut s = outage(60);
    assert_eq!(s.repair(), [(A, 1, 3), (B, 3, 1)]);
    assert_eq!([A, B, C].map(|o| s.coverage(o)), [2, 2, 2]);
    s.set_online(2, true);
    assert!(s.repair().is_empty());
    assert_eq!([A, B, C].map(|o| s.coverage(o)), [3, 3, 2]);
}

#[test]
fn full_ryan_does_not_block_alex() {
    let mut s = outage(40);
    assert_eq!(s.repair(), [(B, 3, 1)]);
    assert_eq!([A, B, C].map(|o| s.coverage(o)), [1, 2, 2]);
    s.set_quota(3, 60 * GB);
    s.set_online(1, false);
    assert!(s.repair().is_empty());
    assert_eq!(s.coverage(A), 0);
    s.set_online(1, true);
    assert_eq!(s.repair(), [(A, 1, 3)]);
}

#[test]
fn capacity_weighted_choice_is_stable_across_insertion_order() {
    fn sample(order: [u64; 3]) -> Vec<u64> {
        let mut s = Cluster::default();
        s.add(0, Account(0), 0, 0);
        for id in order {
            s.add(id, Account(id), if id == 3 { 30000 } else { 10000 }, 50000);
            s.set_zone(id, Some(Zone::Shared(7)));
        }
        (0..2000)
            .map(|i| {
                let obj = Object(0, i);
                s.upload(obj, 1);
                order
                    .into_iter()
                    .find(|id| s.receipt(*id, obj).is_some())
                    .unwrap()
            })
            .collect()
    }
    let chosen = sample([1, 2, 3]);
    assert_eq!(chosen, sample([3, 2, 1]));
    assert!((1100..1300).contains(&chosen.iter().filter(|&&id| id == 3).count()));
}
