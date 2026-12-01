//! Pattern evaluation security limits.

use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use regex_automata::meta;
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind};

use crate::pattern::error::PatternMatchError;

/// Maximum compiled regex size (1 MiB), aligned with STIX pattern `MATCHES` evaluation.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Most distinct objects one `_ref` or `_refs` dereference step may reach.
pub const MAX_PATH_TARGETS: usize = 10_000;

/// Most `_ref` and `_refs` dereferences one object path may contain.
pub const MAX_REF_DEREFERENCES: usize = 8;

/// Steps one evaluation may take before it fails with
/// [`PatternMatchError::StepLimitExceeded`].
pub const MAX_EVAL_STEPS: u64 = 10_000_000;

/// Compiled `MATCHES` regex bytes the process keeps for reuse, shared by
/// every pattern. The least recently used regexes are dropped past it.
pub const MATCHES_REGEX_CACHE_BYTES_GLOBAL: usize = 64 << 20;

/// First size limit tried for a `MATCHES` regex; a regex that needs more is
/// compiled under [`REGEX_SIZE_LIMIT`].
const SMALL_REGEX_SIZE_LIMIT: usize = 64 << 10;

/// Lazy DFA cache capacity per search cache, the `regex` crate's default.
const HYBRID_CACHE_CAPACITY: usize = 2 << 20;

/// Bytes of string data scanned per evaluation step.
const SCAN_BYTES_PER_STEP: usize = 64;

/// Bytes of compiled regex per unit of search weight: a search scanning
/// [`SCAN_BYTES_PER_STEP`] bytes costs one step per unit. A search the lazy
/// DFA gives up on runs in time proportional to the haystack times the
/// regex, and at this rate the step limit bounds that to about a second.
const REGEX_BYTES_PER_WEIGHT: usize = 64;

/// Bytes of compiled regex size limit per evaluation step charged for a compile.
const REGEX_COMPILE_BYTES_PER_STEP: usize = 8;

static REGEX_CACHE: LazyLock<Mutex<RegexCache>> = LazyLock::new(|| {
    Mutex::new(RegexCache {
        entries: hashlink::LruCache::new_unbounded(),
        bytes: 0,
    })
});

#[cfg(test)]
thread_local! {
    /// `MATCHES` regexes compiled on this thread.
    static COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Compile a regex pattern enforcing the size limit used during evaluation.
///
/// STIX §9.6.1 MATCHES: PCRE DOTALL is required (`.` matches newlines).
pub fn compile_regex(pattern: &str) -> Result<regex::Regex, PatternMatchError> {
    regex::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dot_matches_new_line(true)
        .build()
        .map_err(|err| PatternMatchError::RegexCompile {
            msg: err.to_string(),
        })
}

/// Build `pattern` the way [`compile_regex`] does, so it matches the same
/// strings, with its search caches under the caller's control.
fn build_meta(pattern: &str, size_limit: usize) -> Result<meta::Regex, regex::Error> {
    meta::Builder::new()
        .configure(
            meta::Config::new()
                .nfa_size_limit(Some(size_limit))
                .hybrid_cache_capacity(HYBRID_CACHE_CAPACITY)
                .match_kind(MatchKind::LeftmostFirst)
                .utf8_empty(true),
        )
        .syntax(syntax::Config::new().utf8(true).dot_matches_new_line(true))
        .build(pattern)
        .map_err(|err| match (err.size_limit(), err.syntax_error()) {
            (Some(limit), _) => regex::Error::CompiledTooBig(limit),
            (None, Some(syntax)) => regex::Error::Syntax(syntax.to_string()),
            (None, None) => regex::Error::Syntax(err.to_string()),
        })
}

/// Step counter shared by every comparison, path walk, and regex compile of
/// one evaluation.
#[derive(Debug)]
pub(crate) struct Steps {
    used: u64,
    limit: u64,
}

impl Steps {
    pub(crate) fn new() -> Self {
        Self::with_limit(MAX_EVAL_STEPS)
    }

    pub(crate) fn with_limit(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    pub(crate) fn spend(&mut self, steps: u64) -> Result<(), PatternMatchError> {
        self.used = self.used.saturating_add(steps);
        if self.used > self.limit {
            return Err(PatternMatchError::StepLimitExceeded { max: self.limit });
        }
        Ok(())
    }

    /// Charge one step per [`SCAN_BYTES_PER_STEP`] bytes, at least one.
    pub(crate) fn spend_scan(&mut self, bytes: usize) -> Result<(), PatternMatchError> {
        self.spend((bytes / SCAN_BYTES_PER_STEP) as u64 + 1)
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        self.used
    }
}

/// Charges bytes compared by a string scan to [`Steps`] as the scan goes, so
/// a long scan stops at the limit instead of after it finishes.
pub(crate) struct ScanMeter<'s> {
    steps: &'s mut Steps,
    pending: usize,
}

impl<'s> ScanMeter<'s> {
    pub(crate) fn new(steps: &'s mut Steps) -> Self {
        Self { steps, pending: 0 }
    }

    pub(crate) fn add(&mut self, bytes: usize) -> Result<(), PatternMatchError> {
        self.pending += bytes;
        if self.pending >= SCAN_BYTES_PER_STEP {
            let whole = self.pending / SCAN_BYTES_PER_STEP;
            self.pending %= SCAN_BYTES_PER_STEP;
            self.steps.spend(whole as u64)?;
        }
        Ok(())
    }
}

/// A compiled `MATCHES` regex and the search caches kept for it.
pub(crate) struct CompiledRegex {
    regex: meta::Regex,
    /// Heap bytes of the compiled regex, measured once after compiling.
    size: usize,
    /// Search caches not in use. A search takes one (or creates one when
    /// none is free) and returns it, so concurrent searches never share a
    /// cache and later searches reuse the ones already grown.
    caches: Mutex<Vec<meta::Cache>>,
}

impl CompiledRegex {
    fn new(regex: meta::Regex) -> Self {
        Self {
            size: regex.memory_usage(),
            regex,
            caches: Mutex::new(Vec::new()),
        }
    }

    /// Steps charged per [`SCAN_BYTES_PER_STEP`] bytes searched, at least one.
    pub(crate) fn weight(&self) -> u64 {
        (self.size / REGEX_BYTES_PER_WEIGHT).max(1) as u64
    }

    /// Charge a search of `bytes` bytes: `ceil(bytes / 64)` steps, at least
    /// one, times [`CompiledRegex::weight`].
    pub(crate) fn charge(&self, bytes: usize, steps: &mut Steps) -> Result<(), PatternMatchError> {
        let scanned = bytes.div_ceil(SCAN_BYTES_PER_STEP).max(1) as u64;
        steps.spend(scanned.saturating_mul(self.weight()))
    }

    pub(crate) fn is_match(&self, haystack: &str) -> bool {
        let mut cache = lock(&self.caches)
            .pop()
            .unwrap_or_else(|| self.regex.create_cache());
        let found = self.regex.is_match_with(&mut cache, &Input::new(haystack));
        lock(&self.caches).push(cache);
        found
    }

    #[cfg(test)]
    fn idle_caches(&self) -> usize {
        lock(&self.caches).len()
    }
}

/// Compiled `MATCHES` regexes of every pattern, keyed by the constant as
/// written, least recently used first. Each entry is charged the heap bytes
/// of its regex plus its key, and `bytes` stays within
/// [`MATCHES_REGEX_CACHE_BYTES_GLOBAL`].
struct RegexCache {
    entries: hashlink::LruCache<String, (Arc<CompiledRegex>, usize)>,
    bytes: usize,
}

impl RegexCache {
    fn insert(&mut self, constant: &str, regex: &Arc<CompiledRegex>) {
        let charge = regex.size.saturating_add(constant.len());
        if charge > MATCHES_REGEX_CACHE_BYTES_GLOBAL {
            return;
        }
        if let Some((_, previous)) = self
            .entries
            .insert(constant.to_owned(), (Arc::clone(regex), charge))
        {
            self.bytes -= previous;
        }
        self.bytes += charge;
        while self.bytes > MATCHES_REGEX_CACHE_BYTES_GLOBAL {
            let Some((_, (_, evicted))) = self.entries.remove_lru() else {
                break;
            };
            self.bytes -= evicted;
        }
    }
}

/// Compiled regex for the `MATCHES` constant `constant`, NFC-normalized
/// before compiling, from the process-wide cache or compiled now. A compile
/// is charged by the size limit it needed.
pub(crate) fn matches_regex(
    constant: &str,
    steps: &mut Steps,
) -> Result<Arc<CompiledRegex>, PatternMatchError> {
    if let Some((regex, _)) = lock(&REGEX_CACHE).entries.get(constant) {
        return Ok(Arc::clone(regex));
    }
    let normalized = crate::pattern::normalize::nfc(constant);
    let compile_error = |err: regex::Error| PatternMatchError::RegexCompile {
        msg: err.to_string(),
    };
    let (regex, limit) = match build_meta(&normalized, SMALL_REGEX_SIZE_LIMIT) {
        Ok(regex) => (regex, SMALL_REGEX_SIZE_LIMIT),
        Err(regex::Error::CompiledTooBig(_)) => (
            build_meta(&normalized, REGEX_SIZE_LIMIT).map_err(compile_error)?,
            REGEX_SIZE_LIMIT,
        ),
        Err(err) => return Err(compile_error(err)),
    };
    #[cfg(test)]
    COMPILES.with(|count| count.set(count.get() + 1));
    steps.spend((limit / REGEX_COMPILE_BYTES_PER_STEP) as u64)?;
    let regex = Arc::new(CompiledRegex::new(regex));
    lock(&REGEX_CACHE).insert(constant, &regex);
    Ok(regex)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// Bytes and entries held by the process-wide `MATCHES` regex cache.
pub(crate) fn cache_usage() -> (usize, usize) {
    let cache = lock(&REGEX_CACHE);
    (cache.bytes, cache.entries.len())
}

#[cfg(test)]
pub(crate) fn compiles_on_this_thread() -> usize {
    COMPILES.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_matches_new_line_is_enabled() {
        let re = compile_regex("a.b").expect("compile");
        assert!(re.is_match("a\nb"));
        let cached = matches_regex("a.b", &mut Steps::new()).expect("regex");
        assert!(cached.is_match("a\nb"));
    }

    #[test]
    fn rejects_oversized_regex_pattern() {
        let huge = format!("(a){{{REGEX_SIZE_LIMIT}}}");
        assert!(matches!(
            compile_regex(&huge),
            Err(PatternMatchError::RegexCompile { .. })
        ));
        assert_eq!(
            matches_regex(&huge, &mut Steps::new()).err(),
            compile_regex(&huge).err(),
            "both compilers report the same error"
        );
        assert_eq!(
            matches_regex("(", &mut Steps::new()).err(),
            compile_regex("(").err()
        );
    }

    #[test]
    fn cache_compiles_each_constant_once() {
        let constant = format!("^a+{}$", uuid::Uuid::new_v4().simple());
        let before = compiles_on_this_thread();
        let mut steps = Steps::new();
        for _ in 0..10 {
            let cached = matches_regex(&constant, &mut steps).expect("regex");
            assert!(!cached.is_match("aaa"));
            assert!(cached.weight() < 64, "{}", cached.weight());
        }
        assert_eq!(compiles_on_this_thread() - before, 1);
    }

    #[test]
    fn searches_reuse_one_cache_per_concurrent_search() {
        let constant = format!("^b+{}$", uuid::Uuid::new_v4().simple());
        let cached = matches_regex(&constant, &mut Steps::new()).expect("regex");
        for _ in 0..100 {
            assert!(!cached.is_match("bbb"));
        }
        assert_eq!(cached.idle_caches(), 1);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..100 {
                        assert!(!cached.is_match("bbb"));
                    }
                });
            }
        });
        assert!((1..=4).contains(&cached.idle_caches()));
    }

    #[test]
    fn large_regex_is_charged_the_full_size_limit_and_its_size() {
        let mut steps = Steps::new();
        let cached = matches_regex(
            &format!("a{{5000}}{}", uuid::Uuid::new_v4().simple()),
            &mut steps,
        )
        .expect("large regex");
        assert_eq!(
            steps.used(),
            (REGEX_SIZE_LIMIT / REGEX_COMPILE_BYTES_PER_STEP) as u64
        );
        assert!(cached.size > SMALL_REGEX_SIZE_LIMIT, "{}", cached.size);
        assert_eq!(
            cached.weight(),
            (cached.size / REGEX_BYTES_PER_WEIGHT) as u64
        );
        let before = steps.used();
        cached.charge(4096 + 1, &mut steps).expect("charge");
        assert_eq!(steps.used() - before, 65 * cached.weight());
        let before = steps.used();
        cached.charge(0, &mut steps).expect("charge");
        assert_eq!(steps.used() - before, cached.weight());
    }

    #[test]
    fn scan_meter_charges_as_it_goes() {
        let mut steps = Steps::with_limit(2);
        let mut meter = ScanMeter::new(&mut steps);
        meter.add(SCAN_BYTES_PER_STEP - 1).expect("under one step");
        meter.add(SCAN_BYTES_PER_STEP + 1).expect("two steps");
        assert!(meter.add(SCAN_BYTES_PER_STEP).is_err());
    }

    #[test]
    fn steps_fail_past_the_limit() {
        let mut steps = Steps::with_limit(3);
        steps.spend(3).expect("at limit");
        assert_eq!(
            steps.spend(1),
            Err(PatternMatchError::StepLimitExceeded { max: 3 })
        );
    }
}
