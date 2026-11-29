//! The work budget of one runtime placeholder match.
//!
//! An `expand` item whose placeholders hold arrays matches when any
//! combination of their values does. Matching walks the template along the
//! value, so the work is polynomial in the candidates and the value's
//! length, but both come from the event. Each match counts its steps
//! (candidates read, comparisons, automaton matches, and bytes scanned)
//! against a budget; a match that runs out stops and does not match, and
//! its `neq` and `not` forms do not match either, so an inflated event can
//! make a filter fail open but never suppress a detection through it.

use std::cell::Cell;

/// Steps one runtime placeholder match may take before it stops. A step is
/// one candidate read or compared, one byte scanned or put in an automaton,
/// or one automaton match, each a few to a few tens of nanoseconds. Four
/// placeholders of 128 values each take under 2,000 steps against a command
/// line and about 35,000 against a 4 KiB value, so the default leaves a
/// wide margin for real rules while bounding a crafted event to tens of
/// milliseconds per item.
pub const DEFAULT_RUNTIME_PLACEHOLDER_BUDGET: u64 = 1_000_000;

thread_local! {
    static LIMIT: Cell<u64> = const { Cell::new(DEFAULT_RUNTIME_PLACEHOLDER_BUDGET) };
    static EXCEEDED: Cell<u64> = const { Cell::new(0) };
    #[cfg(test)]
    static LAST_USED: Cell<u64> = const { Cell::new(0) };
}

/// Run `f` with `limit` as the budget of every runtime placeholder match it
/// makes on this thread, and return how many of those matches ran out.
pub(crate) fn scoped<R>(limit: u64, f: impl FnOnce() -> R) -> (R, u64) {
    let previous_limit = LIMIT.replace(limit);
    let previous = EXCEEDED.replace(0);
    let result = f();
    let exceeded = EXCEEDED.replace(previous);
    LIMIT.set(previous_limit);
    (result, exceeded)
}

/// How many runtime placeholder matches ran out of budget on this thread
/// in the current scope.
pub(crate) fn exceeded_count() -> u64 {
    EXCEEDED.get()
}

/// The steps left to one runtime placeholder match.
pub(crate) struct Steps {
    #[cfg(test)]
    limit: u64,
    left: Cell<u64>,
    exceeded: Cell<bool>,
}

impl Steps {
    pub(crate) fn new() -> Self {
        let limit = LIMIT.get();
        Self {
            #[cfg(test)]
            limit,
            left: Cell::new(limit),
            exceeded: Cell::new(false),
        }
    }

    /// Spend `n` steps; `false` once the budget has run out.
    pub(crate) fn charge(&self, n: usize) -> bool {
        if self.exceeded.get() {
            return false;
        }
        let n = n as u64;
        let left = self.left.get();
        if n > left {
            self.left.set(0);
            self.exceeded.set(true);
            return false;
        }
        self.left.set(left - n);
        true
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.exceeded.get()
    }

    /// End the match: record a run-out for the enclosing scope and return
    /// the match result, which is `false` when the budget ran out.
    pub(crate) fn finish(self, matched: bool) -> bool {
        #[cfg(test)]
        LAST_USED.set(self.limit - self.left.get());
        if self.exceeded.get() {
            EXCEEDED.set(EXCEEDED.get() + 1);
            return false;
        }
        matched
    }
}

/// The steps the last runtime placeholder match on this thread took.
#[cfg(test)]
pub(crate) fn last_used() -> u64 {
    LAST_USED.get()
}
