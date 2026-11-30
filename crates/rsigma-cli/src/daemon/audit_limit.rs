//! The per-token rate limit on audited API writes.
//!
//! Uses only `std`, so the benchmarks include it by path.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Audited writes each token may make: `requests` per `per`, with a burst of
/// `requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRateLimit {
    pub requests: u32,
    pub per: Duration,
}

/// The rate-limited requests of one token in one window, written as one
/// audit row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RejectedWindow {
    pub(crate) token: Option<String>,
    pub(crate) tenant: Option<String>,
    pub(crate) rejected: u64,
    pub(crate) last_ts: i64,
}

#[derive(Debug)]
struct WriteBucket {
    tokens: f64,
    last: Instant,
    tenant: Option<String>,
    window: Option<(Instant, u64, i64)>,
}

/// A token bucket per API token for audited writes. Rejections are counted
/// per window of `per`, so a flood writes one summary row per window instead
/// of one row per request.
#[derive(Debug)]
pub(crate) struct WriteLimiter {
    limit: AuditRateLimit,
    buckets: Mutex<HashMap<Option<String>, WriteBucket>>,
}

impl WriteLimiter {
    pub(crate) fn new(limit: AuditRateLimit) -> Self {
        Self {
            limit,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Admit one write by `token` at `now`, or return how long until it would
    /// be admitted, together with a finished window of rejections to record.
    pub(crate) fn admit(
        &self,
        token: Option<&str>,
        tenant: Option<&str>,
        now: Instant,
        ts: i64,
    ) -> (Result<(), Duration>, Option<RejectedWindow>) {
        let capacity = f64::from(self.limit.requests);
        let refill_per_sec = capacity / self.limit.per.as_secs_f64();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = buckets
            .entry(token.map(str::to_string))
            .or_insert_with(|| WriteBucket {
                tokens: capacity,
                last: now,
                tenant: tenant.map(str::to_string),
                window: None,
            });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(capacity);
        bucket.last = bucket.last.max(now);
        let finished = Self::close_window(token, bucket, now, self.limit.per, false);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return (Ok(()), finished);
        }
        let (start, rejected, _) = bucket.window.unwrap_or((now, 0, ts));
        bucket.window = Some((start, rejected + 1, ts));
        let wait = Duration::from_secs_f64((1.0 - bucket.tokens) / refill_per_sec);
        (Err(wait), finished)
    }

    fn close_window(
        token: Option<&str>,
        bucket: &mut WriteBucket,
        now: Instant,
        per: Duration,
        force: bool,
    ) -> Option<RejectedWindow> {
        let (start, rejected, last_ts) = bucket.window?;
        if !force && now.saturating_duration_since(start) < per {
            return None;
        }
        bucket.window = None;
        Some(RejectedWindow {
            token: token.map(str::to_string),
            tenant: bucket.tenant.clone(),
            rejected,
            last_ts,
        })
    }

    /// Every window of rejections that has ended by `now` (or every open one
    /// when `force`).
    pub(crate) fn finished_windows(&self, now: Instant, force: bool) -> Vec<RejectedWindow> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets
            .iter_mut()
            .filter_map(|(token, bucket)| {
                Self::close_window(token.as_deref(), bucket, now, self.limit.per, force)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(requests: u32, per_secs: u64) -> WriteLimiter {
        WriteLimiter::new(AuditRateLimit {
            requests,
            per: Duration::from_secs(per_secs),
        })
    }

    #[test]
    fn the_write_limiter_admits_a_burst_then_refuses_and_refills() {
        let limiter = limiter(3, 60);
        let start = Instant::now();
        for _ in 0..3 {
            assert_eq!(limiter.admit(Some("a"), None, start, 1).0, Ok(()));
        }
        let (refused, finished) = limiter.admit(Some("a"), None, start, 1);
        assert!(finished.is_none());
        let wait = refused.unwrap_err();
        assert!(wait <= Duration::from_secs(20) && wait > Duration::from_secs(19));
        // Another token has its own bucket.
        assert_eq!(limiter.admit(Some("b"), None, start, 1).0, Ok(()));
        // One token refills every 20 seconds.
        let later = start + Duration::from_secs(21);
        assert_eq!(limiter.admit(Some("a"), None, later, 22).0, Ok(()));
        assert!(limiter.admit(Some("a"), None, later, 22).0.is_err());
    }

    #[test]
    fn refusals_in_one_window_close_as_one_summary() {
        let limiter = limiter(1, 10);
        let start = Instant::now();
        assert!(limiter.admit(Some("a"), Some("t"), start, 100).0.is_ok());
        for i in 1..=50 {
            let at = start + Duration::from_millis(i * 10);
            assert!(limiter.admit(Some("a"), Some("t"), at, 100).0.is_err());
        }
        assert!(
            limiter
                .finished_windows(start + Duration::from_secs(5), false)
                .is_empty()
        );
        let closed = limiter.finished_windows(start + Duration::from_secs(11), false);
        assert_eq!(
            closed,
            vec![RejectedWindow {
                token: Some("a".into()),
                tenant: Some("t".into()),
                rejected: 50,
                last_ts: 100,
            }]
        );
        assert!(
            limiter
                .finished_windows(start + Duration::from_secs(30), true)
                .is_empty()
        );

        // The next request after a window ends closes it too.
        let next = start + Duration::from_secs(40);
        assert!(limiter.admit(Some("a"), Some("t"), next, 140).0.is_ok());
        assert!(limiter.admit(Some("a"), Some("t"), next, 140).0.is_err());
        let (_, finished) =
            limiter.admit(Some("a"), Some("t"), next + Duration::from_secs(10), 150);
        assert_eq!(finished.map(|w| w.rejected), Some(1));
        assert!(limiter.admit(None, None, next, 140).0.is_ok());
        assert_eq!(
            limiter
                .finished_windows(next + Duration::from_secs(1), true)
                .len(),
            0
        );
    }
}
