//! Rate limits (requirement A-7), in memory only: counters per name and per source address over a
//! fixed window, forgotten when the window ends. Addresses are never written anywhere.

use std::{
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    time::{Duration, Instant},
};

/// At most `max` events per `window` for each key.
struct Counter<K> {
    max: u32,
    window: Duration,
    counts: HashMap<K, (u32, Instant)>,
}

impl<K: Hash + Eq + Clone> Counter<K> {
    fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            counts: HashMap::new(),
        }
    }

    /// Seconds to wait before `key` may act again, if it has used up its window.
    fn blocked(&mut self, key: &K, now: Instant) -> Option<u32> {
        self.forget(now);
        let &(count, start) = self.counts.get(key)?;
        (count >= self.max).then(|| {
            let left = (start + self.window).saturating_duration_since(now);
            u32::try_from(left.as_secs().max(1)).unwrap_or(u32::MAX)
        })
    }

    fn count(&mut self, key: &K, now: Instant) {
        let entry = self.counts.entry(key.clone()).or_insert((0, now));
        entry.0 += 1;
    }

    fn clear(&mut self, key: &K) {
        self.counts.remove(key);
    }

    fn forget(&mut self, now: Instant) {
        let window = self.window;
        self.counts.retain(|_, (_, start)| now.duration_since(*start) < window);
    }
}

/// What a source address or a name may do.
pub struct Limits {
    /// Prelogins, challenges and lookups per source: cheap, but each answer is work.
    asks: Counter<IpAddr>,
    /// Registrations per source.
    registrations: Counter<IpAddr>,
    /// Deposits of mail per source: what contacts do all day, so generous (§14.5).
    deposits: Counter<IpAddr>,
    /// Deposits of contact requests per source (§14.5).
    requests: Counter<IpAddr>,
    /// Relay joins per source (§15.2).
    joins: Counter<IpAddr>,
    /// Failed sign ins per source, and per name: for names with and without an account alike.
    failures_by_source: Counter<IpAddr>,
    failures_by_name: Counter<String>,
}

impl Default for Limits {
    fn default() -> Self {
        const MINUTE: Duration = Duration::from_secs(60);
        Self {
            asks: Counter::new(120, MINUTE),
            registrations: Counter::new(5, 60 * MINUTE),
            deposits: Counter::new(600, MINUTE),
            requests: Counter::new(20, 60 * MINUTE),
            joins: Counter::new(60, MINUTE),
            failures_by_source: Counter::new(30, 15 * MINUTE),
            failures_by_name: Counter::new(10, 15 * MINUTE),
        }
    }
}

impl Limits {
    /// A prelogin, a challenge or a lookup: `Some(seconds)` to wait if over the limit; counts it
    /// otherwise.
    pub fn ask(&mut self, source: IpAddr, now: Instant) -> Option<u32> {
        let wait = self.asks.blocked(&source, now);
        if wait.is_none() {
            self.asks.count(&source, now);
        }
        wait
    }

    pub fn register(&mut self, source: IpAddr, now: Instant) -> Option<u32> {
        Self::take(&mut self.registrations, source, now)
    }

    /// A deposit of mail.
    pub fn deposit(&mut self, source: IpAddr, now: Instant) -> Option<u32> {
        Self::take(&mut self.deposits, source, now)
    }

    /// A deposit of a contact request.
    pub fn request(&mut self, source: IpAddr, now: Instant) -> Option<u32> {
        Self::take(&mut self.requests, source, now)
    }

    /// A relay join.
    pub fn join(&mut self, source: IpAddr, now: Instant) -> Option<u32> {
        Self::take(&mut self.joins, source, now)
    }

    fn take(counter: &mut Counter<IpAddr>, source: IpAddr, now: Instant) -> Option<u32> {
        let wait = counter.blocked(&source, now);
        if wait.is_none() {
            counter.count(&source, now);
        }
        wait
    }

    /// Whether proving a password for `name` from `source` is allowed now.
    pub fn may_try(&mut self, source: IpAddr, name: &str, now: Instant) -> Option<u32> {
        let by_source = self.failures_by_source.blocked(&source, now);
        let by_name = self.failures_by_name.blocked(&name.to_owned(), now);
        by_source.max(by_name)
    }

    pub fn failed(&mut self, source: IpAddr, name: &str, now: Instant) {
        self.failures_by_source.count(&source, now);
        self.failures_by_name.count(&name.to_owned(), now);
    }

    /// A correct password ends the name's count, not the source's.
    pub fn succeeded(&mut self, name: &str) {
        self.failures_by_name.clear(&name.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_blocks_then_forgets() {
        let mut counter = Counter::new(2, Duration::from_secs(60));
        let start = Instant::now();
        assert_eq!(counter.blocked(&1, start), None);
        counter.count(&1, start);
        counter.count(&1, start);
        assert_eq!(counter.blocked(&1, start + Duration::from_secs(10)), Some(50));
        assert_eq!(counter.blocked(&2, start), None, "per key");
        assert_eq!(counter.blocked(&1, start + Duration::from_secs(61)), None);
        assert!(counter.counts.is_empty(), "forgotten");
    }
}
