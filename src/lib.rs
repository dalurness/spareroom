//! In-memory simulation. One cluster per instance, one disk per device.
//! IDs and time are synthetic. Successful writes are assumed verified.
use std::collections::{BTreeMap, BTreeSet};

pub type DeviceId = u64;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Account(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Zone {
    Default(Account),
    Shared(u64),
}
/// Source device and source-local immutable ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Object(pub DeviceId, pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub object: Object,
    pub worker: DeviceId,
    pub revision: u64,
    pub bytes: u64,
    pub generation: u64,
}

#[derive(Clone, Copy)]
struct Reservation {
    object: Object,
    bytes: u64,
    expires: u64,
    revision: u64,
}

struct Device {
    owner: Account,
    zone: Zone,
    revision: u64,
    online: bool,
    quota: u64,
    capacity: u64,
    used: u64,
    pending: BTreeMap<u64, Reservation>,
    copies: BTreeMap<Object, Receipt>,
}

impl Device {
    fn available(&self) -> u64 {
        // Reserve the ceiling of 15% of volume capacity.
        let limit = self.quota.min((self.capacity as u128 * 85 / 100) as u64);
        limit
            .saturating_sub(self.used)
            .saturating_sub(self.pending.values().map(|r| r.bytes).sum())
    }
}

#[derive(Default)]
pub struct Cluster {
    cluster_id: u64,
    devices: BTreeMap<DeviceId, Device>,
    sizes: BTreeMap<Object, u64>,
    now: u64,
    generation: u64,
}

// SplitMix64 finalizer for synthetic IDs, not a cryptographic hash.
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

impl Cluster {
    pub fn new(cluster_id: u64) -> Self {
        Self {
            cluster_id,
            ..Self::default()
        }
    }

    // Weighted rendezvous via an exponential race. Use a stable capacity
    // limit rather than fluctuating free space. Only admitted peers compete.
    fn rank(&self, obj: Object, id: DeviceId) -> f64 {
        let hash = [obj.0, obj.1, id]
            .into_iter()
            .fold(self.cluster_id, |state, value| {
                mix(state.wrapping_add(0x9e3779b97f4a7c15) ^ value)
            });
        let u = ((hash >> 12) as f64 + 0.5) / (1u64 << 52) as f64;
        let d = &self.devices[&id];
        -u.ln() / d.quota.min((d.capacity as u128 * 85 / 100) as u64) as f64
    }
    pub fn add(&mut self, id: DeviceId, owner: Account, quota: u64, capacity: u64) {
        assert!(!self.devices.contains_key(&id));
        self.devices.insert(
            id,
            Device {
                owner,
                zone: Zone::Default(owner),
                revision: 0,
                online: true,
                quota,
                capacity,
                used: 0,
                pending: BTreeMap::new(),
                copies: BTreeMap::new(),
            },
        );
    }

    pub fn set_zone(&mut self, id: DeviceId, zone: Option<Zone>) {
        let d = self.devices.get_mut(&id).unwrap();
        let zone = zone.unwrap_or(Zone::Default(d.owner));
        if d.zone != zone {
            d.zone = zone;
            d.revision += 1;
            d.pending.clear();
        }
    }

    pub fn set_online(&mut self, id: DeviceId, online: bool) {
        self.devices.get_mut(&id).unwrap().online = online;
    }

    pub fn set_quota(&mut self, id: DeviceId, quota: u64) {
        let d = self.devices.get_mut(&id).unwrap();
        if quota < d.quota {
            d.pending.clear();
        }
        d.quota = quota;
    }

    pub fn advance(&mut self, seconds: u64) {
        self.now += seconds;
        for d in self.devices.values_mut() {
            d.pending.retain(|_, r| r.expires > self.now);
        }
    }

    pub fn receipt(&self, id: DeviceId, obj: Object) -> Option<Receipt> {
        self.devices[&id].copies.get(&obj).copied()
    }

    fn eligible(&self, id: DeviceId, obj: Object) -> bool {
        let d = &self.devices[&id];
        d.online && d.zone != self.devices[&obj.0].zone
    }

    fn holders(&self, obj: Object) -> impl Iterator<Item = &Device> {
        self.devices
            .iter()
            .filter(move |(id, d)| self.eligible(**id, obj) && d.copies.contains_key(&obj))
            .map(|(_, d)| d)
    }

    pub fn coverage(&self, obj: Object) -> usize {
        self.holders(obj)
            .map(|d| d.zone)
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn reserve(&mut self, id: DeviceId, obj: Object) -> Option<u64> {
        if !self.eligible(id, obj) {
            return None;
        }
        let bytes = self.sizes[&obj];
        let d = self.devices.get_mut(&id)?;
        if let Some(r) = d.copies.get(&obj) {
            return Some(r.generation);
        }
        if let Some((&token, _)) = d.pending.iter().find(|(_, r)| r.object == obj) {
            return Some(token);
        }
        if d.available() < bytes {
            return None;
        }
        self.generation += 1;
        d.pending.insert(
            self.generation,
            Reservation {
                object: obj,
                bytes,
                expires: self.now + 60,
                revision: d.revision,
            },
        );
        Some(self.generation)
    }

    fn finish(&mut self, id: DeviceId, token: u64) -> Option<Receipt> {
        let d = self.devices.get_mut(&id)?;
        let Some(r) = d.pending.remove(&token) else {
            return d.copies.values().find(|c| c.generation == token).copied();
        };
        if !self.eligible(id, r.object) {
            return None;
        }
        let d = self.devices.get_mut(&id)?;
        let receipt = Receipt {
            object: r.object,
            worker: id,
            revision: r.revision,
            bytes: r.bytes,
            generation: token,
        };
        d.used += r.bytes;
        d.copies.insert(r.object, receipt);
        Some(receipt)
    }

    pub fn upload(&mut self, obj: Object, bytes: u64) {
        assert!(bytes > 0 && self.devices[&obj.0].online);
        assert_eq!(*self.sizes.entry(obj).or_insert(bytes), bytes);
        self.place(obj);
    }

    /// Each returned tuple describes a simulated survivor-to-worker transfer.
    pub fn repair(&mut self) -> Vec<(Object, DeviceId, DeviceId)> {
        let mut transfers = Vec::new();
        for obj in self.sizes.keys().copied().collect::<Vec<_>>() {
            let survivor = self
                .devices
                .iter()
                .find(|(_, d)| d.online && d.copies.contains_key(&obj))
                .map(|(&id, _)| id);
            if let Some(from) = survivor {
                for to in self.place(obj) {
                    transfers.push((obj, from, to));
                }
            }
        }
        transfers
    }

    fn place(&mut self, obj: Object) -> Vec<DeviceId> {
        let mut added = Vec::new();
        while self.coverage(obj) < 2 {
            let candidate = self
                .devices
                .iter()
                .filter(|(id, d)| {
                    self.eligible(**id, obj)
                        && d.available() >= self.sizes[&obj]
                        && !self.holders(obj).any(|h| h.zone == d.zone)
                })
                .min_by_key(|(id, d)| {
                    (
                        self.holders(obj).any(|h| h.owner == d.owner),
                        d.owner == self.devices[&obj.0].owner,
                        // Positive finite f64 scores sort by their unsigned bits.
                        self.rank(obj, **id).to_bits(),
                    )
                })
                .map(|(&id, _)| id);
            let Some(id) = candidate else { break };
            let token = self.reserve(id, obj).unwrap();
            self.finish(id, token).unwrap();
            added.push(id);
        }
        added
    }
}

#[cfg(test)]
mod tests;
