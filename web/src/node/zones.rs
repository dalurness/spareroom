use super::*;

/// Zone changes are replayed from the authenticated roster. Missing epochs
/// in old receipt/index formats refer to the original placement policy.
#[derive(Clone, Default)]
pub(super) struct ZoneHistory(Vec<(u64, usize, String)>);

impl ZoneHistory {
    pub fn changed(&mut self, revision: u64, slot: usize, old_zone: String) {
        self.0.push((revision, slot, old_zone));
    }
    pub fn latest(&self) -> Option<u64> {
        self.0.last().map(|c| c.0)
    }
    pub fn contains(&self, revision: Option<u64>) -> bool {
        revision.is_none_or(|r| self.0.iter().any(|c| c.0 == r))
    }
    pub fn zone(&self, members: &[Member], slot: usize, revision: Option<u64>) -> String {
        self.0
            .iter()
            .find(|(r, changed, _)| *changed == slot && *r > revision.unwrap_or(0))
            .map(|c| c.2.clone())
            .unwrap_or_else(|| members[slot].zone_id())
    }
    pub fn previous_epochs(&self, slot: usize) -> impl Iterator<Item = Option<u64>> + '_ {
        self.0
            .iter()
            .rev()
            .filter(move |c| c.1 == slot)
            .map(|c| Some(c.0 - 1))
    }
    pub fn receipt_revision(&self, slot: usize, revision: Option<u64>) -> u64 {
        self.0
            .iter()
            .rev()
            .find(|(r, changed, _)| *changed == slot && *r <= revision.unwrap_or(0))
            .map_or(1, |c| c.0 + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn later_moves_cannot_reinterpret_an_old_receipt() {
        let mut zones = ZoneHistory::default();
        zones.changed(2, 1, "north".into());
        zones.changed(4, 0, "east".into());
        zones.changed(7, 1, "south".into());
        assert_eq!(zones.zone(&[], 1, None), "north");
        assert_eq!(zones.zone(&[], 1, Some(2)), "south");
        assert_eq!(zones.receipt_revision(1, None), 1);
        assert_eq!(zones.receipt_revision(1, Some(4)), 3);
        assert_eq!(zones.receipt_revision(1, Some(7)), 8);
        assert!(!zones.contains(Some(3)));
    }
}
