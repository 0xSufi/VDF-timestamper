use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Per-IP sliding window rate limiter with bounded memory (LRU eviction).
pub struct RateLimiter {
    requests: Mutex<lru::LruCache<IpAddr, Vec<Instant>>>,
    max_per_minute: usize,
}

impl RateLimiter {
    pub fn new(max_per_minute: usize) -> Self {
        Self {
            requests: Mutex::new(lru::LruCache::new(
                NonZeroUsize::new(50_000).unwrap(),
            )),
            max_per_minute,
        }
    }

    /// Returns true if the request is allowed, false if rate-limited.
    pub async fn check(&self, ip: IpAddr) -> bool {
        let mut map = self.requests.lock().await;
        let now = Instant::now();
        let window = Duration::from_secs(60);

        if let Some(entries) = map.get_mut(&ip) {
            entries.retain(|t| now.duration_since(*t) < window);
            if entries.len() >= self.max_per_minute {
                false
            } else {
                entries.push(now);
                true
            }
        } else {
            map.put(ip, vec![now]);
            true
        }
    }
}
