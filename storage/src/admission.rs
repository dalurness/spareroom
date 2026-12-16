//! One shared gate per worker volume in a single writer process. These are
//! live stream permits, not durable allocations or network authorization.
//! Reconcile storage and journal state before accepting work after restart.

use std::{collections::BTreeSet, io, sync::Mutex};

pub struct Usage {
    /// Installed objects and metadata, excluding temporary files.
    pub occupied: u64,
    /// All staging files, including abandoned uploads.
    pub temporary: u64,
    /// Current bytes available to the worker on this filesystem.
    pub free: u64,
    pub capacity: u64,
}

#[derive(Debug)]
pub enum AdmissionError {
    Busy,
    Full,
    Invalid,
    Unavailable(io::Error),
    Poisoned,
}

struct State {
    quota: u64,
    reserved: u64,
    active: BTreeSet<[u8; 16]>,
}

pub struct Admission {
    state: Mutex<State>,
    floor_percent: u8,
}

#[must_use = "keep the permit alive until the upload is installed or aborted"]
pub struct Permit<'a> {
    gate: &'a Admission,
    transfer: [u8; 16],
    bytes: u64,
}

impl Admission {
    pub fn new(quota: u64) -> Self {
        Self {
            state: Mutex::new(State {
                quota,
                reserved: 0,
                active: BTreeSet::new(),
            }),
            floor_percent: 15,
        }
    }

    pub fn with_floor(mut self, percent: u8) -> Result<Self, AdmissionError> {
        if percent > 100 {
            return Err(AdmissionError::Invalid);
        }
        self.floor_percent = percent;
        Ok(self)
    }

    /// Point-in-time total of live permits, including allocation overhead.
    /// Reporting must not wait behind the filesystem scan in reserve().
    /// None means unavailable, not zero.
    pub fn reserved_bytes(&self) -> Option<u64> {
        self.state.try_lock().ok().map(|state| state.reserved)
    }

    /// Existing streams retain their reservations. New admissions observe
    /// the changed limit immediately, even if existing usage exceeds it.
    pub fn set_quota(&self, quota: u64) -> Result<(), AdmissionError> {
        self.state
            .lock()
            .map_err(|_| AdmissionError::Poisoned)?
            .quota = quota;
        Ok(())
    }

    fn headroom(&self, state: &State, usage: &Usage) -> Result<u64, AdmissionError> {
        if usage.free > usage.capacity {
            return Err(AdmissionError::Invalid);
        }
        let floor =
            (u128::from(usage.capacity) * u128::from(self.floor_percent)).div_ceil(100) as u64;
        let physical = usage.free.saturating_sub(floor);
        let quota = state
            .quota
            .saturating_sub(usage.occupied)
            .saturating_sub(usage.temporary);
        Ok(physical.min(quota).saturating_sub(state.reserved))
    }

    /// Reservations and headroom at this observation. Writes still need a permit.
    pub fn capacity(&self, usage: &Usage) -> Result<(u64, u64), AdmissionError> {
        let state = self.state.lock().map_err(|_| AdmissionError::Poisoned)?;
        Ok((state.reserved, self.headroom(&state, usage)?))
    }

    /// Request the maximum additional allocation, including metadata overhead.
    /// Sample fresh usage under the gate lock. The callback must not reenter
    /// this gate. In-flight bytes already on disk may count twice until the
    /// permit drops, intentionally favoring refusal over oversubscription.
    pub fn reserve(
        &self,
        transfer: [u8; 16],
        bytes: u64,
        sample: impl FnOnce() -> io::Result<Usage>,
    ) -> Result<Permit<'_>, AdmissionError> {
        if bytes == 0 {
            return Err(AdmissionError::Invalid);
        }
        let mut state = self.state.lock().map_err(|_| AdmissionError::Poisoned)?;
        if state.active.contains(&transfer) {
            return Err(AdmissionError::Busy);
        }
        let usage = sample().map_err(AdmissionError::Unavailable)?;
        if bytes > self.headroom(&state, &usage)? {
            return Err(AdmissionError::Full);
        }
        state.reserved += bytes;
        state.active.insert(transfer);
        Ok(Permit {
            gate: self,
            transfer,
            bytes,
        })
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        // A poisoned gate permanently rejects admissions.
        if let Ok(mut state) = self.gate.state.lock() {
            state.active.remove(&self.transfer);
            state.reserved -= self.bytes;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> io::Result<Usage> {
        Ok(Usage {
            occupied: 20,
            temporary: 10,
            free: 900,
            capacity: 1000,
        })
    }

    #[test]
    fn reservation_report_does_not_wait_on_an_admission_scan() {
        let gate = Admission::new(100);
        let permit = gate
            .reserve([1; 16], 60, || {
                assert_eq!(gate.reserved_bytes(), None);
                sample()
            })
            .unwrap();
        assert_eq!(gate.reserved_bytes(), Some(60));
        gate.set_quota(0).unwrap();
        assert_eq!(gate.reserved_bytes(), Some(60));
        drop(permit);
        assert_eq!(gate.reserved_bytes(), Some(0));
    }

    #[test]
    fn reservations_include_temporary_bytes() {
        let gate = Admission::new(100);
        let permit = gate.reserve([1; 16], 70, sample).unwrap();
        assert!(matches!(
            gate.reserve([2; 16], 1, sample),
            Err(AdmissionError::Full)
        ));
        assert_eq!(gate.capacity(&sample().unwrap()).unwrap(), (70, 0));
        drop(permit);
        assert_eq!(gate.capacity(&sample().unwrap()).unwrap(), (0, 70));
        assert!(gate.reserve([2; 16], 70, sample).is_ok());
    }

    #[test]
    fn overlapping_streams_cannot_exceed_quota_or_reuse_a_transfer() {
        let gate = Admission::new(100);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let contenders = [1, 2].map(|id| {
                scope.spawn({
                    let gate = &gate;
                    let barrier = &barrier;
                    move || {
                        barrier.wait();
                        let permit = gate.reserve([id; 16], 40, sample);
                        barrier.wait();
                        permit.is_ok()
                    }
                })
            });
            assert_eq!(
                contenders
                    .map(|h| h.join().unwrap())
                    .into_iter()
                    .filter(|x| *x)
                    .count(),
                1
            );
        });
        let _permit = gate.reserve([1; 16], 1, sample).unwrap();
        assert!(matches!(
            gate.reserve([1; 16], 1, sample),
            Err(AdmissionError::Busy)
        ));
    }

    #[test]
    fn lower_quota_blocks_new_uploads_even_after_existing_streams_finish() {
        let gate = Admission::new(500);
        let used = || {
            Ok(Usage {
                occupied: 342,
                ..sample()?
            })
        };
        let permit = gate.reserve([1; 16], 1, used).unwrap();
        gate.set_quota(200).unwrap();
        assert!(matches!(
            gate.reserve([2; 16], 1, used),
            Err(AdmissionError::Full)
        ));
        drop(permit);
        assert!(matches!(
            gate.reserve([2; 16], 1, used),
            Err(AdmissionError::Full)
        ));
        gate.set_quota(353).unwrap();
        assert!(gate.reserve([2; 16], 1, used).is_ok());
    }

    #[test]
    fn floor_rounds_up_and_uses_actual_free_space() {
        let sample = || {
            Ok(Usage {
                occupied: 0,
                temporary: 0,
                free: 20,
                capacity: 101,
            })
        };
        let gate = Admission::new(u64::MAX);
        assert!(matches!(
            gate.reserve([1; 16], 5, sample),
            Err(AdmissionError::Full)
        ));
        assert!(gate.reserve([1; 16], 4, sample).is_ok());
        let gate = gate.with_floor(20).unwrap();
        assert!(matches!(
            gate.reserve([1; 16], 1, sample),
            Err(AdmissionError::Full)
        ));
    }

    #[test]
    fn invalid_or_missing_usage_fails_closed() {
        let gate = Admission::new(u64::MAX);
        let huge = || {
            Ok(Usage {
                occupied: u64::MAX,
                temporary: 1,
                free: u64::MAX,
                capacity: u64::MAX,
            })
        };
        assert!(matches!(
            gate.reserve([1; 16], 1, huge),
            Err(AdmissionError::Full)
        ));
        assert!(matches!(
            gate.reserve([1; 16], 1, || Err(io::ErrorKind::NotFound.into())),
            Err(AdmissionError::Unavailable(_))
        ));
        assert!(gate.reserve([1; 16], 1, sample).is_ok());
    }
}
