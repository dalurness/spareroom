//! Per-client admission for unauthenticated browser steps. The recovery flow
//! keeps global caps as a backstop. Without this layer a single client could
//! fill those caps and lock every other user out.
//!
//! The client address comes from a header that an operator-trusted reverse
//! proxy overwrites, such as `X-Real-IP`, and only when the operator names
//! that header. Keys are used for rate limiting only, never authorization.
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ClientKey {
    /// No trusted header configured, or it was missing or malformed.
    Shared,
    V4([u8; 4]),
    /// IPv6 clients are grouped by /64, a typical single-subscriber prefix.
    V6Prefix([u8; 8]),
}

impl ClientKey {
    /// Parse the right-most address of a proxy header value. A proxy that
    /// appends to `X-Forwarded-For` writes the address it observed last.
    pub fn from_header(value: Option<&str>) -> Self {
        let Some(last) = value.and_then(|v| v.rsplit(',').next()) else {
            return Self::Shared;
        };
        let text = last.trim();
        let text = text
            .strip_prefix('[')
            .and_then(|t| t.split_once(']').map(|(ip, _)| ip))
            .unwrap_or(text);
        match text.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Self::V4(ip.octets()),
            Ok(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => Self::V6Prefix(ip.octets()[..8].try_into().unwrap()),
            },
            Err(_) => Self::Shared,
        }
    }
}

pub struct ClientLimiter {
    window: u64,
    per_client: usize,
    shared: usize,
    max_clients: usize,
    hits: HashMap<ClientKey, VecDeque<u64>>,
}

impl ClientLimiter {
    /// `shared` is the budget for [`ClientKey::Shared`], which stands for
    /// every client that the operator's proxy did not identify.
    pub fn new(window: u64, per_client: usize, shared: usize, max_clients: usize) -> Self {
        Self {
            window,
            per_client,
            shared,
            max_clients,
            hits: HashMap::new(),
        }
    }

    fn prune(&mut self, now: u64) {
        let window = self.window;
        self.hits.retain(|_, times| {
            // A clock rollback keeps the bucket rather than resetting it.
            while times
                .front()
                .is_some_and(|&t| t <= now && now - t >= window)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
    }

    /// Record one attempt and report whether it is within the client's budget.
    pub fn allow(&mut self, key: &ClientKey, now: u64) -> bool {
        self.prune(now);
        if !self.hits.contains_key(key) && self.hits.len() >= self.max_clients {
            return false;
        }
        let times = self.hits.entry(key.clone()).or_default();
        let budget = if *key == ClientKey::Shared {
            self.shared
        } else {
            self.per_client
        };
        if times.len() >= budget || times.back().is_some_and(|&t| t > now) {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_right_most_proxy_address() {
        assert_eq!(
            ClientKey::from_header(Some("198.51.100.1, 203.0.113.9")),
            ClientKey::V4([203, 0, 113, 9])
        );
        assert_eq!(
            ClientKey::from_header(Some("::ffff:192.0.2.4")),
            ClientKey::V4([192, 0, 2, 4])
        );
        assert_eq!(
            ClientKey::from_header(Some("[2001:db8:1:2:aaaa::1]:443")),
            ClientKey::from_header(Some("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(
            ClientKey::from_header(Some("2001:db8:1:2::1")),
            ClientKey::from_header(Some("2001:db8:1:3::1"))
        );
        for bad in [None, Some(""), Some("unknown"), Some("1.2.3.4.5")] {
            assert_eq!(ClientKey::from_header(bad), ClientKey::Shared);
        }
    }

    #[test]
    fn one_client_cannot_exhaust_another_clients_budget() {
        let mut limit = ClientLimiter::new(60, 3, 5, 10);
        let attacker = ClientKey::V4([203, 0, 113, 1]);
        let user = ClientKey::V4([198, 51, 100, 2]);
        for _ in 0..3 {
            assert!(limit.allow(&attacker, 100));
        }
        assert!(!limit.allow(&attacker, 101));
        assert!(limit.allow(&user, 101));
        // The window rolls forward.
        assert!(!limit.allow(&attacker, 159));
        assert!(limit.allow(&attacker, 160));
    }

    #[test]
    fn unidentified_clients_share_a_separate_budget() {
        let mut limit = ClientLimiter::new(60, 1, 3, 10);
        for _ in 0..3 {
            assert!(limit.allow(&ClientKey::Shared, 5));
        }
        assert!(!limit.allow(&ClientKey::Shared, 5));
        assert!(limit.allow(&ClientKey::V4([9; 4]), 5));
    }

    #[test]
    fn bounds_tracked_clients_and_survives_clock_rollback() {
        let mut limit = ClientLimiter::new(60, 2, 5, 2);
        assert!(limit.allow(&ClientKey::V4([1; 4]), 10));
        assert!(limit.allow(&ClientKey::V4([2; 4]), 10));
        assert!(!limit.allow(&ClientKey::V4([3; 4]), 10));
        assert!(limit.allow(&ClientKey::V4([3; 4]), 70));
        // Going back in time neither resets nor admits.
        assert!(!limit.allow(&ClientKey::V4([3; 4]), 20));
    }
}
