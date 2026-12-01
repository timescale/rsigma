//! The work budget of one rule evaluation.
//!
//! `expand` and `fieldref` items compare event values against candidates
//! that also come from the event, so their work grows with what the event
//! holds. Every such comparison counts its steps (candidates read,
//! comparisons, automaton matches, and bytes scanned) against one budget
//! that covers the whole evaluation of a rule against an event: every item,
//! every array member, and every value a keyword item searches. A
//! comparison that cannot pay for its next step stops and is undecided, and
//! so is anything it decides: the negation of an undecided verdict is still
//! undecided. The engine fires a rule whose condition is undecided, with a
//! marker, and keeps a detection whose filter is undecided, so an inflated
//! event can neither hide a detection nor make a filter suppress one.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::Outcome;
use super::candidates::Prepared;

/// Steps one rule evaluation may take before its runtime placeholder and
/// `fieldref` comparisons stop. A step is one candidate read or compared,
/// one byte scanned or put in an automaton, or one automaton match, each a
/// few to a few tens of nanoseconds. Four placeholders of 128 values each
/// take under 2,000 steps against a command line and about 35,000 against
/// a 4 KiB value, so the default leaves a wide margin for real rules while
/// bounding a crafted event to tens of milliseconds per rule.
pub const DEFAULT_RUNTIME_PLACEHOLDER_BUDGET: u64 = 1_000_000;

/// Steps a field-less (keyword) item may take on one event value, out of
/// the rule's budget, so values that cannot match do not use up the budget
/// before the value that does.
pub const DEFAULT_STEPS_PER_VALUE: u64 = 4_096;

/// The state of one rule evaluation: the steps left and the candidates each
/// `expand` and `fieldref` item resolved from the event, so array members
/// and event values reuse them instead of resolving them again.
pub(crate) struct EvalCx<'e> {
    #[cfg(test)]
    limit: u64,
    left: Cell<u64>,
    /// The steps left to the event value a keyword item is testing.
    value_left: Cell<Option<u64>>,
    /// Charges refused so far, by the rule budget or a value allowance.
    refusals: Cell<u64>,
    /// Whether the rule budget refused a charge.
    #[cfg(test)]
    exhausted: Cell<bool>,
    /// By item key; a rule has few `expand` and `fieldref` items, so a
    /// list costs less to build and search than a map.
    prepared: RefCell<Vec<(usize, Rc<Prepared<'e>>)>>,
}

impl<'e> EvalCx<'e> {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            #[cfg(test)]
            limit,
            left: Cell::new(limit),
            value_left: Cell::new(None),
            refusals: Cell::new(0),
            #[cfg(test)]
            exhausted: Cell::new(false),
            prepared: RefCell::new(Vec::new()),
        }
    }

    /// Spend `n` steps; `false`, without doing the work, once the rule
    /// budget or the current value's allowance cannot pay for them. A rule
    /// budget that refuses a charge stays empty for the rest of the
    /// evaluation.
    pub(crate) fn charge(&self, n: usize) -> bool {
        let n = n as u64;
        let value_left = self.value_left.get();
        if value_left.is_some_and(|v| n > v) {
            self.value_left.set(Some(0));
            self.refuse();
            return false;
        }
        let left = self.left.get();
        if n > left {
            self.left.set(0);
            #[cfg(test)]
            self.exhausted.set(true);
            self.refuse();
            return false;
        }
        self.left.set(left - n);
        if let Some(v) = value_left {
            self.value_left.set(Some(v - n));
        }
        true
    }

    /// [`Self::charge`] for a set or automaton built once and reused for every
    /// value: it draws on the rule budget only, never on a value's allowance.
    pub(crate) fn charge_shared(&self, n: usize) -> bool {
        let outer = self.value_left.take();
        let paid = self.charge(n);
        self.value_left.set(outer);
        paid
    }

    fn refuse(&self) {
        self.refusals.set(self.refusals.get() + 1);
    }

    /// A mark to pass to [`Self::decide`] after a comparison.
    pub(crate) fn mark(&self) -> u64 {
        self.refusals.get()
    }

    /// The verdict of a comparison started at `mark`: a match stands, and a
    /// miss is undecided when a charge was refused since.
    pub(crate) fn decide(&self, mark: u64, matched: bool) -> Outcome {
        if matched {
            Outcome::Match
        } else if self.refusals.get() != mark {
            Outcome::Undecided
        } else {
            Outcome::NoMatch
        }
    }

    /// Run `f` on one event value with [`DEFAULT_STEPS_PER_VALUE`] of
    /// its own, still drawn from the rule budget.
    pub(crate) fn per_value<R>(&self, f: impl FnOnce() -> R) -> R {
        let outer = self.value_left.replace(Some(DEFAULT_STEPS_PER_VALUE));
        let result = f();
        self.value_left.set(outer);
        result
    }

    /// Whether the rule budget ran out during this evaluation.
    #[cfg(test)]
    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted.get()
    }

    /// Whether the rule budget or a value allowance refused a charge during
    /// this evaluation.
    pub(crate) fn ran_out(&self) -> bool {
        self.refusals.get() > 0
    }

    /// The steps this evaluation took.
    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        self.limit - self.left.get()
    }

    /// Whether the item at `key` resolved its candidates already.
    pub(crate) fn has_prepared(&self, key: usize) -> bool {
        self.prepared.borrow().iter().any(|(k, _)| *k == key)
    }

    /// The candidates the item at `key` resolved from the event, resolved
    /// with `build` on first use.
    pub(crate) fn prepared(
        &self,
        key: usize,
        build: impl FnOnce() -> Prepared<'e>,
    ) -> Rc<Prepared<'e>> {
        if let Some((_, found)) = self.prepared.borrow().iter().find(|(k, _)| *k == key) {
            return Rc::clone(found);
        }
        let built = Rc::new(build());
        self.prepared.borrow_mut().push((key, Rc::clone(&built)));
        built
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_charge_empties_the_rule_budget() {
        let cx = EvalCx::new(10);
        let mark = cx.mark();
        assert!(cx.charge(4));
        assert_eq!(cx.decide(mark, false), Outcome::NoMatch);
        assert!(!cx.charge(7));
        assert!(cx.exhausted());
        assert_eq!(cx.used(), 10);
        assert!(!cx.charge(1));
        assert!(cx.charge(0));
        assert_eq!(cx.decide(mark, false), Outcome::Undecided);
        assert_eq!(cx.decide(mark, true), Outcome::Match);
    }

    #[test]
    fn a_value_allowance_refuses_without_emptying_the_rule_budget() {
        let cx = EvalCx::new(10 * DEFAULT_STEPS_PER_VALUE);
        let mark = cx.mark();
        let refused = cx.per_value(|| {
            assert!(cx.charge(DEFAULT_STEPS_PER_VALUE as usize - 1));
            cx.charge(2)
        });
        assert!(!refused);
        assert!(!cx.exhausted());
        assert_eq!(cx.decide(mark, false), Outcome::Undecided);
        assert!(cx.per_value(|| cx.charge(DEFAULT_STEPS_PER_VALUE as usize)));
        assert!(cx.charge(5 * DEFAULT_STEPS_PER_VALUE as usize));
        assert!(cx.per_value(|| {
            cx.charge_shared(2 * DEFAULT_STEPS_PER_VALUE as usize) && cx.charge(1)
        }));
    }
}
