//! Pattern evaluation security limits.

use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use regex_automata::hybrid::dfa as lazy;
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind, meta};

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

/// NFA states per unit of fallback weight. A search the lazy DFA cannot
/// finish runs the meta regex, whose work per haystack byte grows with the
/// NFA states active at once, so it is charged up front one step per unit
/// for every [`SCAN_BYTES_PER_STEP`] bytes. Realistic regexes keep few of
/// their states active; a regex built to keep thousands active costs a few
/// times more time per step than the lazy DFA does.
const NFA_STATES_PER_WEIGHT: usize = 16;

/// Bytes of lazy DFA states built per evaluation step. Building a state
/// takes a few nanoseconds per byte of it.
const DFA_BUILD_BYTES_PER_STEP: usize = 16;

/// Haystack bytes the lazy DFA walks between two charges to [`Steps`].
const DFA_METER_BYTES: usize = 4096;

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

/// Forward Thompson NFA for `pattern` without capture states, compiled as
/// the meta regex compiles its own for its lazy DFA.
fn build_nfa(pattern: &str, size_limit: usize) -> Result<thompson::NFA, PatternMatchError> {
    thompson::Compiler::new()
        .syntax(syntax::Config::new().utf8(true).dot_matches_new_line(true))
        .configure(
            thompson::Config::new()
                .nfa_size_limit(Some(size_limit))
                .which_captures(thompson::WhichCaptures::None),
        )
        .build(pattern)
        .map_err(|err| PatternMatchError::RegexCompile {
            msg: err.to_string(),
        })
}

/// Forward lazy DFA over `nfa` with the settings the meta regex gives its
/// own: it quits on a non-ASCII byte next to a Unicode word boundary, and
/// gives up once it keeps clearing its cache for little progress. `None`
/// when the cache cannot hold the few states it needs.
fn build_lazy_dfa(nfa: thompson::NFA) -> Option<lazy::DFA> {
    lazy::Builder::new()
        .configure(
            lazy::Config::new()
                .match_kind(MatchKind::LeftmostFirst)
                .unicode_word_boundary(true)
                .cache_capacity(HYBRID_CACHE_CAPACITY)
                .minimum_cache_clear_count(Some(3))
                .minimum_bytes_per_state(Some(10)),
        )
        .build_from_nfa(nfa)
        .ok()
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
///
/// A search walks the forward lazy DFA one byte at a time with a fresh
/// cache, charging the bytes it reads and the states it builds as it goes,
/// so its cost is the work it does and the same search always costs the
/// same steps. Only when the lazy DFA quits (on a non-ASCII byte next to a
/// Unicode word boundary) or gives up (when it keeps rebuilding its states)
/// does the search fall back to the meta regex, charged before it starts by
/// the haystack's length times the regex's NFA states.
pub(crate) struct CompiledRegex {
    regex: meta::Regex,
    dfa: Option<lazy::DFA>,
    /// Heap bytes of the meta regex, measured once after compiling.
    size: usize,
    /// States of the regex's forward NFA.
    nfa_states: usize,
    /// Meta regex caches not in use. A fallback search takes one (or
    /// creates one when none is free) and returns it, so concurrent searches
    /// never share a cache.
    caches: Mutex<Vec<meta::Cache>>,
}

/// Why the lazy DFA left a search to the meta regex.
struct Unfinished;

impl CompiledRegex {
    fn new(regex: meta::Regex, nfa: thompson::NFA) -> Self {
        Self {
            size: regex.memory_usage(),
            nfa_states: nfa.states().len(),
            dfa: build_lazy_dfa(nfa),
            regex,
            caches: Mutex::new(Vec::new()),
        }
    }

    /// Heap bytes this entry holds, for the process-wide cache budget.
    fn heap_bytes(&self) -> usize {
        self.size + self.dfa.as_ref().map_or(0, lazy::DFA::memory_usage)
    }

    /// Steps charged per [`SCAN_BYTES_PER_STEP`] bytes of a fallback
    /// search, at least one.
    pub(crate) fn weight(&self) -> u64 {
        (self.nfa_states / NFA_STATES_PER_WEIGHT).max(1) as u64
    }

    /// Whether the regex matches somewhere in `haystack`, charging the work
    /// to `steps`.
    pub(crate) fn is_match(
        &self,
        haystack: &str,
        steps: &mut Steps,
    ) -> Result<bool, PatternMatchError> {
        if let Some(dfa) = &self.dfa
            && let Ok(found) = lazy_search(dfa, haystack.as_bytes(), steps)?
        {
            return Ok(found);
        }
        let scanned = haystack.len().div_ceil(SCAN_BYTES_PER_STEP).max(1) as u64;
        steps.spend(scanned.saturating_mul(self.weight()))?;
        let mut cache = lock(&self.caches)
            .pop()
            .unwrap_or_else(|| self.regex.create_cache());
        let found = self.regex.is_match_with(&mut cache, &Input::new(haystack));
        lock(&self.caches).push(cache);
        Ok(found)
    }

    #[cfg(test)]
    fn idle_caches(&self) -> usize {
        lock(&self.caches).len()
    }
}

/// Earliest unanchored forward search of `haystack` with the lazy DFA and a
/// fresh cache, so states built by earlier searches never make it cheaper,
/// charging one step per [`SCAN_BYTES_PER_STEP`] bytes read (at least one)
/// and one per [`DFA_BUILD_BYTES_PER_STEP`] bytes of states built, every
/// [`DFA_METER_BYTES`] bytes. `Unfinished` when the lazy DFA quits or gives
/// up, after charging what it did.
fn lazy_search(
    dfa: &lazy::DFA,
    haystack: &[u8],
    steps: &mut Steps,
) -> Result<Result<bool, Unfinished>, PatternMatchError> {
    let cache = &mut lazy::Cache::new(dfa);
    let mut meter = BuildMeter::new(cache);
    let input = Input::new(haystack).earliest(true);
    let Ok(mut sid) = dfa.start_state_forward(cache, &input) else {
        meter.charge(cache, 0, steps)?;
        return Ok(Err(Unfinished));
    };
    cache.search_start(0);
    let mut found = None;
    let mut at = 0usize;
    'walk: for chunk in haystack.chunks(DFA_METER_BYTES) {
        for &byte in chunk {
            if sid.is_tagged() {
                if sid.is_match() {
                    found = Some(true);
                    break 'walk;
                }
                if sid.is_dead() {
                    found = Some(false);
                    break 'walk;
                }
                if sid.is_quit() {
                    break 'walk;
                }
            }
            match dfa.next_state(cache, sid, byte) {
                Ok(next) => sid = next,
                Err(_) => break 'walk,
            }
            at += 1;
            if at.is_multiple_of(SCAN_BYTES_PER_STEP) {
                cache.search_update(at);
            }
        }
        cache.search_update(at);
        meter.charge(cache, at, steps)?;
    }
    if found.is_none() && at == haystack.len() && !sid.is_quit() {
        found = if sid.is_match() {
            Some(true)
        } else if sid.is_dead() {
            Some(false)
        } else {
            match dfa.next_eoi_state(cache, sid) {
                Ok(eoi) if eoi.is_quit() => None,
                Ok(eoi) => Some(eoi.is_match()),
                Err(_) => None,
            }
        };
    }
    cache.search_finish(at);
    meter.charge(cache, at, steps)?;
    Ok(found.ok_or(Unfinished))
}

/// Charges a lazy DFA search for the bytes it read and the states it built
/// since the previous charge. The first charge is at least one step.
struct BuildMeter {
    read_steps: u64,
    clears: usize,
    memory: usize,
}

impl BuildMeter {
    fn new(cache: &lazy::Cache) -> Self {
        Self {
            read_steps: 0,
            clears: cache.clear_count(),
            memory: cache.memory_usage(),
        }
    }

    fn charge(
        &mut self,
        cache: &lazy::Cache,
        read: usize,
        steps: &mut Steps,
    ) -> Result<(), PatternMatchError> {
        let clears = cache.clear_count();
        let memory = cache.memory_usage();
        let built = if clears == self.clears {
            memory.saturating_sub(self.memory)
        } else {
            (clears - self.clears)
                .saturating_mul(HYBRID_CACHE_CAPACITY)
                .saturating_add(memory)
        };
        let read_steps = (read.div_ceil(SCAN_BYTES_PER_STEP) as u64).max(1);
        let spent = read_steps - self.read_steps + (built / DFA_BUILD_BYTES_PER_STEP) as u64;
        self.read_steps = read_steps;
        self.clears = clears;
        self.memory = memory;
        steps.spend(spent)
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
        let charge = regex.heap_bytes().saturating_add(constant.len());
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
    let nfa = build_nfa(&normalized, limit)?;
    #[cfg(test)]
    COMPILES.with(|count| count.set(count.get() + 1));
    steps.spend((limit / REGEX_COMPILE_BYTES_PER_STEP) as u64)?;
    let regex = Arc::new(CompiledRegex::new(regex, nfa));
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

    fn is_match(regex: &CompiledRegex, haystack: &str) -> bool {
        regex
            .is_match(haystack, &mut Steps::with_limit(u64::MAX))
            .expect("unlimited")
    }

    fn charged(regex: &CompiledRegex, haystack: &str) -> u64 {
        let mut steps = Steps::with_limit(u64::MAX);
        regex.is_match(haystack, &mut steps).expect("unlimited");
        steps.used()
    }

    #[test]
    fn dot_matches_new_line_is_enabled() {
        let re = compile_regex("a.b").expect("compile");
        assert!(re.is_match("a\nb"));
        let cached = matches_regex("a.b", &mut Steps::new()).expect("regex");
        assert!(is_match(&cached, "a\nb"));
    }

    /// The lazy DFA walk, and the meta regex it falls back to, agree with
    /// `regex::Regex` on whether each regex matches each haystack.
    #[test]
    fn search_agrees_with_the_regex_crate() {
        let regexes = [
            "",
            "a",
            "^a+$",
            "a.b",
            "^$",
            "(?m)^b$",
            "\\bfoo\\b",
            "\\Bo",
            "(?i)straße",
            "\\w+@\\w+\\.\\w+",
            "\\d{3}",
            "[^a]",
            "é+",
            "(?-u:\\b)x",
            "a|",
            "x*",
            "^(?i)(cloudflare|google).*$",
            "(?i)^.*powershell(\\.exe)?\\s+.*DownloadString.*$",
            "^.+>-add GlobalSign.cer -c -s -r localMachine Root$",
            "[ab]*a[ab]{12}",
            "\\xd4\\xc3",
            "(?s).",
            "\\z",
            "\\A\\z",
        ];
        let haystacks = [
            "",
            "a",
            "b",
            "aaa",
            "a\nb",
            "foo",
            "xfoo",
            "foo bar",
            "éfooé",
            "Straße",
            "STRASSE",
            "x@y.z",
            "123",
            "été",
            "b\nb",
            "ab",
            "Google DNS",
            "cloudflare",
            "cmd /c powershell.exe -w hidden IEX DownloadString(x)",
            "abababababababab",
            "\u{d4}\u{c3}",
            "ünïcödé foo",
            "x",
        ];
        for pattern in regexes {
            let reference = compile_regex(pattern).expect("reference");
            let cached = matches_regex(pattern, &mut Steps::new()).expect("regex");
            for haystack in haystacks {
                assert_eq!(
                    is_match(&cached, haystack),
                    reference.is_match(haystack),
                    "{pattern:?} on {haystack:?}"
                );
                let long = format!("{}{haystack}", "z".repeat(DFA_METER_BYTES + 7));
                assert_eq!(
                    is_match(&cached, &long),
                    reference.is_match(&long),
                    "{pattern:?} on a long haystack ending in {haystack:?}"
                );
            }
        }
    }

    #[test]
    fn lazy_dfa_search_is_charged_by_the_bytes_it_reads() {
        let constant = format!("q{}", uuid::Uuid::new_v4().simple());
        let cached = matches_regex(&constant, &mut Steps::new()).expect("regex");
        assert!(cached.dfa.is_some());
        let haystack = "z".repeat(4096 + 1);
        let start = charged(&cached, "");
        assert!(start > 1, "a fresh cache builds the start states");
        assert_eq!(
            charged(&cached, &haystack),
            start + 64,
            "the walk reads 4097 bytes and builds no new state"
        );
        let anchored = matches_regex(&format!("^{constant}"), &mut Steps::new()).expect("regex");
        assert_eq!(
            charged(&anchored, &haystack),
            charged(&anchored, ""),
            "the walk stops at a dead state"
        );
    }

    #[test]
    fn fallback_search_is_charged_its_worst_case_before_it_starts() {
        let constant = format!("\\bfoo{}\\b", uuid::Uuid::new_v4().simple());
        let cached = matches_regex(&constant, &mut Steps::new()).expect("regex");
        assert_eq!(
            cached.weight(),
            (cached.nfa_states / NFA_STATES_PER_WEIGHT).max(1) as u64
        );
        let haystack = format!("{}é", "z".repeat(4096));
        let scanned = haystack.len().div_ceil(SCAN_BYTES_PER_STEP) as u64;
        let worst = scanned * cached.weight();
        let mut steps = Steps::with_limit(worst - 1);
        assert_eq!(
            cached.is_match(&haystack, &mut steps),
            Err(PatternMatchError::StepLimitExceeded { max: worst - 1 })
        );
        assert_eq!(cached.idle_caches(), 0, "the meta regex never ran");
        let total = charged(&cached, &haystack);
        assert_eq!(cached.idle_caches(), 1, "the search fell back");
        assert!(total > worst, "{total} steps, {worst} for the fallback");
        let mut steps = Steps::with_limit(total - 1);
        assert_eq!(
            cached.is_match(&haystack, &mut steps),
            Err(PatternMatchError::StepLimitExceeded { max: total - 1 })
        );
        let mut steps = Steps::with_limit(total);
        assert_eq!(cached.is_match(&haystack, &mut steps), Ok(false));
    }

    #[test]
    fn repeated_searches_charge_the_same_steps() {
        let id = uuid::Uuid::new_v4().simple();
        let mut tail = String::new();
        let mut seed = 0x9e37_79b9_u32;
        for _ in 0..60_000 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            tail.push(if seed & 1 == 0 { 'a' } else { 'b' });
        }
        let cases = [
            (format!("(?i)power{id}"), "z".repeat(3 * DFA_METER_BYTES), 0),
            (
                format!("\\bfoo{id}\\b"),
                format!("{}é", "z".repeat(4096)),
                1,
            ),
            (format!("[ab]*a[ab]{{200}}{id}"), tail, 1),
        ];
        for (constant, haystack, fallbacks) in &cases {
            let cached = matches_regex(constant, &mut Steps::new()).expect("regex");
            let first = charged(&cached, haystack);
            assert_eq!(cached.idle_caches(), *fallbacks, "{constant}");
            for _ in 0..3 {
                assert_eq!(charged(&cached, haystack), first, "{constant}");
            }
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| assert_eq!(charged(&cached, haystack), first, "{constant}"));
                }
            });
        }
    }

    #[test]
    fn a_long_walk_stops_at_the_step_limit_before_it_ends() {
        let constant = format!("r{}", uuid::Uuid::new_v4().simple());
        let cached = matches_regex(&constant, &mut Steps::new()).expect("regex");
        let haystack = "z".repeat(64 * DFA_METER_BYTES);
        let mut steps = Steps::with_limit(100);
        assert_eq!(
            cached.is_match(&haystack, &mut steps),
            Err(PatternMatchError::StepLimitExceeded { max: 100 })
        );
        assert!(steps.used() <= 100 + (DFA_METER_BYTES / SCAN_BYTES_PER_STEP) as u64 + 1);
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
            assert!(!is_match(&cached, "aaa"));
        }
        assert_eq!(compiles_on_this_thread() - before, 1);
    }

    #[test]
    fn fallback_searches_reuse_one_cache_per_concurrent_search() {
        let constant = format!("\\bb+{}\\b", uuid::Uuid::new_v4().simple());
        let cached = matches_regex(&constant, &mut Steps::new()).expect("regex");
        assert!(!is_match(&cached, "bbb"));
        assert_eq!(cached.idle_caches(), 0, "the lazy DFA finished the search");
        for _ in 0..100 {
            assert!(!is_match(&cached, "bbbé"));
        }
        assert_eq!(cached.idle_caches(), 1);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..100 {
                        assert!(!is_match(&cached, "bbbé"));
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
        assert!(cached.nfa_states > 5000, "{}", cached.nfa_states);
        assert_eq!(
            cached.weight(),
            (cached.nfa_states / NFA_STATES_PER_WEIGHT) as u64
        );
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
