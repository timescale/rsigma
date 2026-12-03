//! In-memory response cache for [`HttpEnricher`](super::http::HttpEnricher).
//!
//! Keyed on a SHA-256 digest of `(method, url, body, headers)` with a
//! configurable TTL. The rendered headers are part of the key because a
//! header template can carry a per-result value such as the tenant. Only
//! the digest is kept, so a request with a large templated body or URL costs
//! 32 bytes of key. Each `HttpEnricher` instance owns its own cache so two
//! recipes that hit the same URL with different API keys (different
//! `Authorization` headers) cannot accidentally share each other's cached
//! responses.
//!
//! The cache holds at most [`DEFAULT_HTTP_CACHE_MAX_ENTRIES`] entries and
//! [`DEFAULT_HTTP_CACHE_MAX_BYTES`] bytes of responses by default (both
//! configurable), evicting the least recently used entry past either bound.
//! A response larger than a sixteenth of the byte budget is not cached.
//! Entries expire in insertion order, and every insert and lookup drops the
//! expired ones, so a stream of distinct requests never keeps more than the
//! bounds allow, whether or not anything looks the old entries up again.
//!
//! Mandatory in practice for any rate-limited API (VirusTotal: 4 req/min
//! on the free tier) and a major win for any duplicate-detection burst.
//! Off by default; `cache_ttl: <duration>` on the enricher config flips
//! it on.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Default for the most entries one cache holds.
pub const DEFAULT_HTTP_CACHE_MAX_ENTRIES: usize = 10_000;

/// Default for the most response bytes one cache holds.
pub const DEFAULT_HTTP_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Bytes charged to every entry on top of its response, for the key and
/// bookkeeping.
const ENTRY_OVERHEAD_BYTES: usize = 96;

/// Composite cache key for one cached HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Request method, normalized to upper case (`GET`, `POST`, …).
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Request body (empty when no body).
    pub body: Vec<u8>,
    /// Rendered request headers, in request order.
    pub headers: Vec<(String, String)>,
}

impl CacheKey {
    /// Build a cache key from raw components.
    pub fn new(method: &str, url: &str, body: Option<&[u8]>) -> Self {
        Self {
            method: method.to_ascii_uppercase(),
            url: url.to_string(),
            body: body.unwrap_or_default().to_vec(),
            headers: Vec::new(),
        }
    }

    /// Add the rendered request headers to the key, so two requests that
    /// differ only in a header never share a cached response.
    #[must_use]
    pub fn with_headers(mut self, headers: &[(String, String)]) -> Self {
        self.headers = headers.to_vec();
        self
    }

    /// The SHA-256 digest the cache stores in place of the key. Every part
    /// is length-prefixed, so no two keys share a digest input.
    pub fn digest(&self) -> [u8; 32] {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        let mut part = |bytes: &[u8]| {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        };
        part(self.method.as_bytes());
        part(self.url.as_bytes());
        part(&self.body);
        part(&(self.headers.len() as u64).to_le_bytes());
        for (name, value) in &self.headers {
            part(name.as_bytes());
            part(value.as_bytes());
        }
        hasher.finalize().into()
    }
}

struct CacheEntry {
    value: serde_json::Value,
    bytes: usize,
    stored_at: Instant,
    /// Insertion number, matched against the expiry queue.
    inserted: u64,
    /// Position in the recency order.
    used: u64,
}

/// Outcome of a cache lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheOutcome {
    /// Entry was present and within TTL; the cached value was returned.
    Hit,
    /// No entry for this key.
    Miss,
    /// Entry was present but past its TTL; lazily evicted on read.
    Expired,
}

/// Stats counters that survive across [`HttpResponseCache::lookup`] /
/// [`HttpResponseCache::insert`] calls, exposed as
/// `rsigma_enrichment_http_cache_{hits,misses,expirations}_total`.
#[derive(Default)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub expirations: u64,
}

impl std::fmt::Debug for CacheStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheStats")
            .field("hits", &self.hits)
            .field("misses", &self.misses)
            .field("expirations", &self.expirations)
            .finish()
    }
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<[u8; 32], CacheEntry>,
    /// Keys by last use, oldest first.
    recency: BTreeMap<u64, [u8; 32]>,
    /// Keys by insertion time, oldest first. An item whose insertion
    /// number no longer matches its entry is stale and skipped.
    expiry: VecDeque<(Instant, [u8; 32], u64)>,
    bytes: usize,
    counter: u64,
    stats: CacheStats,
}

impl CacheState {
    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn remove(&mut self, key: &[u8; 32]) -> Option<CacheEntry> {
        let entry = self.entries.remove(key)?;
        self.recency.remove(&entry.used);
        self.bytes -= entry.bytes;
        Some(entry)
    }

    /// Drop every entry stored at or before `cutoff`. Returns how many.
    fn expire(&mut self, cutoff: Option<Instant>) -> usize {
        let Some(cutoff) = cutoff else {
            return 0;
        };
        let mut removed = 0;
        while let Some(&(stored_at, key, inserted)) = self.expiry.front() {
            if stored_at > cutoff {
                break;
            }
            self.expiry.pop_front();
            if self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.inserted == inserted)
            {
                self.remove(&key);
                removed += 1;
            }
        }
        self.stats.expirations += removed as u64;
        removed
    }

    /// Drop stale expiry items once they outnumber the entries, so the
    /// queue stays proportional to the cache.
    fn compact(&mut self) {
        if self.expiry.len() > 2 * self.entries.len() + 64 {
            let entries = &self.entries;
            self.expiry.retain(|(_, key, inserted)| {
                entries
                    .get(key)
                    .is_some_and(|entry| entry.inserted == *inserted)
            });
        }
    }
}

/// In-memory `(method, url, body, headers) → JSON value` cache with TTL and
/// entry and byte bounds.
///
/// Cheap to clone (`Arc`-wrapped internals); each enricher instance keeps
/// its own clone in its hot path, and the daemon may share instances
/// across enricher reload cycles when the config has not changed.
#[derive(Clone)]
pub struct HttpResponseCache {
    inner: Arc<HttpResponseCacheInner>,
}

struct HttpResponseCacheInner {
    state: Mutex<CacheState>,
    ttl: Duration,
    max_entries: usize,
    max_bytes: usize,
}

impl HttpResponseCache {
    /// Build a new cache with the given TTL and the default bounds.
    ///
    /// A `ttl` of zero is treated as "disabled" — every lookup returns
    /// [`CacheOutcome::Miss`] and inserts are no-ops, so call sites can
    /// always go through the cache without checking `cache_ttl > 0`.
    pub fn new(ttl: Duration) -> Self {
        Self::bounded(
            ttl,
            DEFAULT_HTTP_CACHE_MAX_ENTRIES,
            DEFAULT_HTTP_CACHE_MAX_BYTES,
        )
    }

    /// Build a cache that holds at most `max_entries` entries and
    /// `max_bytes` bytes of responses. Zero bounds are treated as one.
    pub fn bounded(ttl: Duration, max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(HttpResponseCacheInner {
                state: Mutex::new(CacheState::default()),
                ttl,
                max_entries: max_entries.max(1),
                max_bytes: max_bytes.max(1),
            }),
        }
    }

    /// An empty cache with this cache's TTL and bounds.
    pub fn empty_like(&self) -> Self {
        Self::bounded(self.inner.ttl, self.inner.max_entries, self.inner.max_bytes)
    }

    /// Returns true when this cache is "off" (TTL is zero).
    pub fn is_disabled(&self) -> bool {
        self.inner.ttl.is_zero()
    }

    /// Configured TTL.
    pub fn ttl(&self) -> Duration {
        self.inner.ttl
    }

    /// The most entries the cache holds.
    pub fn max_entries(&self) -> usize {
        self.inner.max_entries
    }

    /// The most response bytes the cache holds.
    pub fn max_bytes(&self) -> usize {
        self.inner.max_bytes
    }

    fn cutoff(&self, now: Instant) -> Option<Instant> {
        now.checked_sub(self.inner.ttl)
    }

    /// Look up `key`. Returns the cached value if it is present and
    /// within TTL; expires it otherwise.
    pub fn lookup(&self, key: &CacheKey) -> (CacheOutcome, Option<serde_json::Value>) {
        self.lookup_at(&key.digest(), Instant::now())
    }

    fn lookup_at(
        &self,
        digest: &[u8; 32],
        now: Instant,
    ) -> (CacheOutcome, Option<serde_json::Value>) {
        let mut state = self.inner.state.lock();
        if self.is_disabled() {
            state.stats.misses += 1;
            return (CacheOutcome::Miss, None);
        }
        let cutoff = self.cutoff(now);
        let expired = state
            .entries
            .get(digest)
            .is_some_and(|entry| cutoff.is_some_and(|cutoff| entry.stored_at <= cutoff));
        if expired {
            state.remove(digest);
            state.stats.expirations += 1;
            state.expire(cutoff);
            return (CacheOutcome::Expired, None);
        }
        state.expire(cutoff);
        let used = state.next();
        let Some(entry) = state.entries.get_mut(digest) else {
            state.stats.misses += 1;
            return (CacheOutcome::Miss, None);
        };
        let previous = std::mem::replace(&mut entry.used, used);
        let value = entry.value.clone();
        state.recency.remove(&previous);
        state.recency.insert(used, *digest);
        state.stats.hits += 1;
        (CacheOutcome::Hit, Some(value))
    }

    /// The value under `key` when it is present and within TTL, without
    /// counting a lookup, marking it used, or expiring anything.
    /// [`Self::record_hit`] counts it once the caller serves it.
    pub(crate) fn peek(&self, key: &CacheKey) -> Option<serde_json::Value> {
        if self.is_disabled() {
            return None;
        }
        let cutoff = self.cutoff(Instant::now());
        let state = self.inner.state.lock();
        state
            .entries
            .get(&key.digest())
            .filter(|entry| cutoff.is_none_or(|cutoff| entry.stored_at > cutoff))
            .map(|entry| entry.value.clone())
    }

    /// Count a hit on `key` and mark it used, as [`Self::lookup`] does for
    /// a value it returns.
    pub(crate) fn record_hit(&self, key: &CacheKey) {
        let digest = key.digest();
        let mut state = self.inner.state.lock();
        state.stats.hits += 1;
        let used = state.next();
        let Some(entry) = state.entries.get_mut(&digest) else {
            return;
        };
        let previous = std::mem::replace(&mut entry.used, used);
        state.recency.remove(&previous);
        state.recency.insert(used, digest);
    }

    /// Insert `value` under `key`, charging the size of its JSON text to
    /// the byte budget. No-op when the cache is disabled.
    pub fn insert(&self, key: CacheKey, value: serde_json::Value) {
        let bytes = serde_json::to_vec(&value).map_or(0, |text| text.len());
        self.insert_sized(key, value, bytes);
    }

    /// Insert `value` under `key`, charging `bytes` (the size of the
    /// response it came from) to the byte budget. A value larger than a
    /// sixteenth of the budget is not cached.
    pub fn insert_sized(&self, key: CacheKey, value: serde_json::Value, bytes: usize) {
        self.insert_at(key.digest(), value, bytes, Instant::now());
    }

    fn insert_at(&self, digest: [u8; 32], value: serde_json::Value, bytes: usize, now: Instant) {
        if self.is_disabled() {
            return;
        }
        let bytes = bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
        let mut state = self.inner.state.lock();
        state.remove(&digest);
        state.expire(self.cutoff(now));
        if bytes > (self.inner.max_bytes / 16).max(ENTRY_OVERHEAD_BYTES) {
            return;
        }
        let inserted = state.next();
        state.entries.insert(
            digest,
            CacheEntry {
                value,
                bytes,
                stored_at: now,
                inserted,
                used: inserted,
            },
        );
        state.recency.insert(inserted, digest);
        state.expiry.push_back((now, digest, inserted));
        state.bytes += bytes;
        while state.entries.len() > self.inner.max_entries || state.bytes > self.inner.max_bytes {
            let Some((_, oldest)) = state.recency.pop_first() else {
                break;
            };
            if let Some(entry) = state.entries.remove(&oldest) {
                state.bytes -= entry.bytes;
            }
        }
        state.compact();
    }

    /// Remove every entry whose stored_at + TTL is in the past. Inserts and
    /// lookups already do this as they go; a caller may also run it from a
    /// timer to release memory while the cache is idle.
    pub fn evict_expired(&self) -> usize {
        if self.is_disabled() {
            return 0;
        }
        let mut state = self.inner.state.lock();
        let removed = state.expire(self.cutoff(Instant::now()));
        state.compact();
        removed
    }

    /// Snapshot the cumulative cache stats since construction.
    pub fn stats(&self) -> (u64, u64, u64) {
        let state = self.inner.state.lock();
        (
            state.stats.hits,
            state.stats.misses,
            state.stats.expirations,
        )
    }

    /// Number of entries currently held.
    pub fn len(&self) -> usize {
        self.inner.state.lock().entries.len()
    }

    /// Response bytes currently held, as charged to the byte budget.
    pub fn bytes(&self) -> usize {
        self.inner.state.lock().bytes
    }

    /// True when no entries are held.
    pub fn is_empty(&self) -> bool {
        self.inner.state.lock().entries.is_empty()
    }
}

impl std::fmt::Debug for HttpResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (h, m, x) = self.stats();
        f.debug_struct("HttpResponseCache")
            .field("ttl", &self.inner.ttl)
            .field("max_entries", &self.inner.max_entries)
            .field("max_bytes", &self.inner.max_bytes)
            .field("len", &self.len())
            .field("hits", &h)
            .field("misses", &m)
            .field("expirations", &x)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: usize) -> [u8; 32] {
        CacheKey::new("GET", &format!("https://x/{i}"), None).digest()
    }

    #[test]
    fn disabled_cache_always_misses() {
        let cache = HttpResponseCache::new(Duration::from_secs(0));
        assert!(cache.is_disabled());
        let key = CacheKey::new("GET", "https://x", None);
        cache.insert(key.clone(), serde_json::json!("v"));
        let (out, val) = cache.lookup(&key);
        assert_eq!(out, CacheOutcome::Miss);
        assert!(val.is_none());
    }

    #[test]
    fn hit_then_miss_after_ttl() {
        let cache = HttpResponseCache::new(Duration::from_secs(60));
        let start = Instant::now();
        cache.insert_at(key(0), serde_json::json!("v"), 1, start);
        let (out, val) = cache.lookup_at(&key(0), start + Duration::from_secs(1));
        assert_eq!(out, CacheOutcome::Hit);
        assert_eq!(val, Some(serde_json::json!("v")));

        let (out, val) = cache.lookup_at(&key(0), start + Duration::from_secs(61));
        assert_eq!(out, CacheOutcome::Expired);
        assert!(val.is_none());
    }

    #[test]
    fn body_separates_keys() {
        let a = CacheKey::new("POST", "https://x", Some(b"a"));
        let b = CacheKey::new("POST", "https://x", Some(b"b"));
        assert_ne!(a.digest(), b.digest());
        let cache = HttpResponseCache::new(Duration::from_secs(60));
        cache.insert(a.clone(), serde_json::json!(1));
        let (out, _) = cache.lookup(&b);
        assert_eq!(out, CacheOutcome::Miss);
    }

    #[test]
    fn method_difference_separates_keys() {
        let a = CacheKey::new("GET", "https://x", None);
        let b = CacheKey::new("POST", "https://x", None);
        assert_ne!(a.digest(), b.digest());
        let tenant = |t: &str| vec![("X-Tenant".to_string(), t.to_string())];
        assert_ne!(
            CacheKey::new("GET", "https://x", None)
                .with_headers(&tenant("a"))
                .digest(),
            CacheKey::new("GET", "https://x", None)
                .with_headers(&tenant("b"))
                .digest(),
            "requests that differ only in a header have different keys"
        );
        assert_ne!(
            CacheKey::new("GET", "https://x/a", Some(b"b")).digest(),
            CacheKey::new("GET", "https://x/ab", None).digest(),
            "moving bytes between parts changes the digest"
        );
    }

    #[test]
    fn evict_expired_drops_old_entries() {
        let cache = HttpResponseCache::new(Duration::from_millis(20));
        for i in 0..5 {
            cache.insert(
                CacheKey::new("GET", &format!("https://x/{i}"), None),
                serde_json::json!(i),
            );
        }
        std::thread::sleep(Duration::from_millis(40));
        let evicted = cache.evict_expired();
        assert_eq!(evicted, 5);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.bytes(), 0);
    }

    #[test]
    fn stats_counters_increment() {
        let cache = HttpResponseCache::new(Duration::from_secs(60));
        let key = CacheKey::new("GET", "https://x", None);
        let (_, _) = cache.lookup(&key);
        cache.insert(key.clone(), serde_json::json!("v"));
        let (_, _) = cache.lookup(&key);
        let (_, _) = cache.lookup(&key);
        let (hits, misses, _exp) = cache.stats();
        assert_eq!(hits, 2);
        assert_eq!(misses, 1);
    }

    #[test]
    fn unique_requests_stay_within_the_entry_bound() {
        let cache = HttpResponseCache::bounded(Duration::from_secs(3600), 100, usize::MAX);
        let start = Instant::now();
        for i in 0..10_000 {
            cache.insert_at(key(i), serde_json::json!(i), 8, start);
            assert!(cache.len() <= 100);
        }
        assert_eq!(cache.len(), 100);
        let state = cache.inner.state.lock();
        assert!(state.expiry.len() <= 2 * state.entries.len() + 64);
        assert_eq!(state.recency.len(), state.entries.len());
    }

    #[test]
    fn the_least_recently_used_entry_goes_first() {
        let cache = HttpResponseCache::bounded(Duration::from_secs(3600), 2, usize::MAX);
        let start = Instant::now();
        cache.insert_at(key(0), serde_json::json!(0), 1, start);
        cache.insert_at(key(1), serde_json::json!(1), 1, start);
        assert_eq!(cache.lookup_at(&key(0), start).0, CacheOutcome::Hit);
        cache.insert_at(key(2), serde_json::json!(2), 1, start);
        assert_eq!(cache.lookup_at(&key(0), start).0, CacheOutcome::Hit);
        assert_eq!(cache.lookup_at(&key(1), start).0, CacheOutcome::Miss);
        assert_eq!(cache.lookup_at(&key(2), start).0, CacheOutcome::Hit);
    }

    #[test]
    fn large_responses_respect_the_byte_budget() {
        let budget = 1024 * 1024;
        let cache = HttpResponseCache::bounded(Duration::from_secs(3600), usize::MAX, budget);
        let start = Instant::now();
        for i in 0..1000 {
            cache.insert_at(key(i), serde_json::json!(i), 60 * 1024, start);
            assert!(cache.bytes() <= budget);
        }
        assert!(cache.len() >= 15);
        cache.insert_at(key(5000), serde_json::json!("huge"), budget, start);
        assert_eq!(cache.lookup_at(&key(5000), start).0, CacheOutcome::Miss);
        assert!(cache.bytes() <= budget);
    }

    #[test]
    fn entries_expire_on_insert_without_a_lookup() {
        let ttl = Duration::from_secs(60);
        let cache = HttpResponseCache::new(ttl);
        let start = Instant::now();
        for i in 0..50 {
            cache.insert_at(key(i), serde_json::json!(i), 8, start);
        }
        cache.insert_at(key(100), serde_json::json!(100), 8, start + ttl * 2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.stats().2, 50);
    }

    #[test]
    fn replacing_an_entry_keeps_one_copy() {
        let cache = HttpResponseCache::new(Duration::from_secs(60));
        let start = Instant::now();
        for i in 0..10 {
            cache.insert_at(key(0), serde_json::json!(i), 100, start);
        }
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.bytes(), 100 + ENTRY_OVERHEAD_BYTES);
        assert_eq!(
            cache.lookup_at(&key(0), start).1,
            Some(serde_json::json!(9))
        );
    }
}
