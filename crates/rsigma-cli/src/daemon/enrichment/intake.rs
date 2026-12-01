//! The sink's enrichment intake: which batches it enriches, when it sheds
//! them, and the order it hands them back in.
//!
//! The sink enriches a bounded number of batches at once. A batch that no
//! enricher applies to never waits for one of those slots. Unless delivery
//! is ordered, a batch that does need enrichment waits for a slot at most
//! the pipeline's intake timeout (its `queue_timeout`, or the longest
//! enricher timeout) and is then shed: delivered unenriched with status
//! `shed` for each enricher that applies. When the waiting line is full,
//! the batch that has waited longest is shed to make room, so intake never
//! stops for enrichment. Ordered delivery keeps arrival order instead, so
//! the sink stops taking batches while every slot is busy.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::Stream;
use futures_util::stream::{FuturesOrdered, FuturesUnordered};
use rsigma_eval::EvaluationResult;
use rsigma_runtime::EnrichmentPipeline;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::{Instant, Sleep};

/// A batch ready for the sinks, with what the caller passed along with it.
pub(crate) struct Delivery<T> {
    pub results: Vec<EvaluationResult>,
    pub token: T,
    /// Whether the batch went through the enrichment pipeline, and so may
    /// have had every result dropped.
    pub enriched: bool,
}

enum Running<T> {
    Ordered(FuturesOrdered<JoinHandle<T>>),
    AsCompleted(FuturesUnordered<JoinHandle<T>>),
}

impl<T> Running<T> {
    fn push(&mut self, task: JoinHandle<T>) {
        match self {
            Self::Ordered(queue) => queue.push_back(task),
            Self::AsCompleted(queue) => queue.push(task),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Ordered(queue) => queue.len(),
            Self::AsCompleted(queue) => queue.len(),
        }
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<T, JoinError>>> {
        match self {
            Self::Ordered(queue) => Pin::new(queue).poll_next(cx),
            Self::AsCompleted(queue) => Pin::new(queue).poll_next(cx),
        }
    }
}

/// A batch waiting for a slot.
struct Waiting<T> {
    results: Vec<EvaluationResult>,
    token: T,
    pipeline: Arc<EnrichmentPipeline>,
    queued: Instant,
    deadline: Instant,
}

/// Batches that may wait for a slot, per slot.
const WAITING_PER_SLOT: usize = 16;

pub(crate) struct EnrichmentIntake<T> {
    running: Running<Delivery<T>>,
    waiting: VecDeque<Waiting<T>>,
    /// Batches enriched at once.
    slots: usize,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<T: Send + 'static> EnrichmentIntake<T> {
    pub(crate) fn new(ordered: bool) -> Self {
        Self {
            running: if ordered {
                Running::Ordered(FuturesOrdered::new())
            } else {
                Running::AsCompleted(FuturesUnordered::new())
            },
            waiting: VecDeque::new(),
            slots: 1,
            sleep: None,
        }
    }

    pub(crate) fn ordered(&self) -> bool {
        matches!(self.running, Running::Ordered(_))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.running.len() == 0 && self.waiting.is_empty()
    }

    /// Whether the sink should take another batch now, with `slots`
    /// batches enriched at once.
    pub(crate) fn accepts(&self, slots: usize) -> bool {
        !self.ordered() || self.running.len() < slots
    }

    /// Take a batch. Returns a batch ready for the sinks at once: this one
    /// when nothing needs to enrich it, or the one shed to make room for it.
    pub(crate) fn push(
        &mut self,
        pipeline: Option<Arc<EnrichmentPipeline>>,
        results: Vec<EvaluationResult>,
        token: T,
        slots: usize,
    ) -> Option<Delivery<T>> {
        self.slots = slots.max(1);
        let pipeline = pipeline.filter(|p| results.iter().any(|r| p.applies_to(r)));
        let Some(pipeline) = pipeline else {
            let ready = Delivery {
                results,
                token,
                enriched: false,
            };
            if self.ordered() && self.running.len() > 0 {
                self.running.push(tokio::spawn(async move { ready }));
                return None;
            }
            return Some(ready);
        };
        if self.ordered() {
            self.spawn(pipeline, results, token);
            return None;
        }
        self.promote();
        if self.running.len() < self.slots && self.waiting.is_empty() {
            self.spawn(pipeline, results, token);
            return None;
        }
        let shed = if self.waiting.len() >= self.slots.saturating_mul(WAITING_PER_SLOT) {
            self.waiting.pop_front().map(Self::shed)
        } else {
            None
        };
        let queued = Instant::now();
        self.waiting.push_back(Waiting {
            results,
            token,
            deadline: queued + pipeline.intake_timeout(),
            pipeline,
            queued,
        });
        shed
    }

    fn shed(waiting: Waiting<T>) -> Delivery<T> {
        let Waiting {
            mut results,
            token,
            pipeline,
            queued,
            ..
        } = waiting;
        pipeline.shed(&mut results, queued.elapsed());
        Delivery {
            results,
            token,
            enriched: true,
        }
    }

    /// The next batch ready for the sinks: one whose enrichment finished, or
    /// one shed after waiting out its intake timeout. Pends while there is
    /// none. Cancel-safe.
    pub(crate) async fn next(&mut self) -> Result<Delivery<T>, JoinError> {
        poll_fn(|cx| self.poll_next(cx)).await
    }

    fn spawn(
        &mut self,
        pipeline: Arc<EnrichmentPipeline>,
        results: Vec<EvaluationResult>,
        token: T,
    ) {
        self.running.push(tokio::spawn(async move {
            let mut results = results;
            pipeline.run(&mut results).await;
            Delivery {
                results,
                token,
                enriched: true,
            }
        }));
    }

    /// Start waiting batches while slots are free.
    fn promote(&mut self) {
        while self.running.len() < self.slots {
            let Some(waiting) = self.waiting.pop_front() else {
                break;
            };
            self.spawn(waiting.pipeline, waiting.results, waiting.token);
        }
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Delivery<T>, JoinError>> {
        loop {
            self.promote();
            if let Poll::Ready(Some(done)) = self.running.poll_next(cx) {
                return Poll::Ready(done);
            }
            let Some(deadline) = self.waiting.front().map(|w| w.deadline) else {
                self.sleep = None;
                return Poll::Pending;
            };
            if deadline <= Instant::now() {
                let waiting = self.waiting.pop_front().expect("a waiting batch");
                return Poll::Ready(Ok(Self::shed(waiting)));
            }
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
            if sleep.deadline() != deadline {
                sleep.as_mut().reset(deadline);
            }
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use rsigma_eval::{DetectionBody, ResultBody, RuleHeader};
    use rsigma_runtime::{EnrichError, Enricher, EnricherKind, Scope};

    use super::*;

    /// Succeeds for every key after `delay`, for rules in its scope.
    struct SlowUpstream {
        delay: Duration,
        timeout: Duration,
        scope: Scope,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Enricher for SlowUpstream {
        fn kind(&self) -> EnricherKind {
            EnricherKind::Detection
        }
        fn id(&self) -> &str {
            "slow"
        }
        fn inject_field(&self) -> &str {
            "owner"
        }
        fn timeout(&self) -> Duration {
            self.timeout
        }
        fn scope(&self) -> &Scope {
            &self.scope
        }
        fn request_key(&self, result: &EvaluationResult) -> Option<String> {
            Some(user(result).to_string())
        }
        async fn enrich(&self, result: &mut EvaluationResult) -> Result<(), EnrichError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            let owner = serde_json::json!(user(result));
            rsigma_runtime::enrichment::inject_enrichment(result, "owner", owner);
            Ok(())
        }
    }

    fn detection(rule: &str, user: &str) -> EvaluationResult {
        EvaluationResult {
            header: RuleHeader {
                rule_title: rule.to_string(),
                rule_id: Some(rule.to_string()),
                tenant_id: None,
                level: None,
                tags: vec![],
                custom_attributes: Arc::new(HashMap::new()),
                enrichments: None,
                ruleset: None,
            },
            body: ResultBody::Detection(DetectionBody {
                matched_selections: vec![],
                matched_fields: vec![],
                event: Some(serde_json::json!({ "User": user })),
                evaluation: None,
            }),
            enrichment_status: Default::default(),
        }
    }

    fn user(result: &EvaluationResult) -> &str {
        result
            .as_detection()
            .and_then(|d| d.event.as_ref())
            .and_then(|e| e["User"].as_str())
            .unwrap_or_default()
    }

    fn owner(delivery: &Delivery<usize>) -> Option<serde_json::Value> {
        delivery.results[0]
            .header
            .enrichments
            .as_ref()
            .and_then(|m| m.get("owner"))
            .cloned()
    }

    #[tokio::test(start_paused = true)]
    async fn slow_distinct_keys_do_not_delay_unenriched_detection() {
        let timeout = Duration::from_secs(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![Box::new(SlowUpstream {
                delay: timeout * 9 / 10,
                timeout,
                scope: Scope::new(vec!["slow-rule".into()], vec![], vec![]).unwrap(),
                calls: calls.clone(),
            })],
            2,
        ));
        let slots = 2;
        let batches = slots + slots * WAITING_PER_SLOT + 16;
        let mut intake = EnrichmentIntake::new(false);
        let mut delivered = Vec::new();
        for i in 0..batches {
            let batch = vec![detection("slow-rule", &format!("user-{i}"))];
            delivered.extend(intake.push(Some(pipeline.clone()), batch, i, slots));
        }
        assert!(
            delivered.iter().map(|d| d.token).eq(slots..slots + 16),
            "a full waiting line sheds the batches that waited longest"
        );

        let sent = Instant::now();
        let other = intake
            .push(
                Some(pipeline.clone()),
                vec![detection("other-rule", "user-x")],
                usize::MAX,
                slots,
            )
            .expect("a detection no enricher applies to is ready at once");
        assert!(sent.elapsed() < Duration::from_millis(100));
        assert!(!other.enriched);
        assert_eq!(owner(&other), None);

        while !intake.is_empty() {
            delivered.push(intake.next().await.unwrap());
        }
        assert!(
            sent.elapsed() < timeout * 3,
            "the waiting batches were shed after the intake timeout: {:?}",
            sent.elapsed()
        );
        assert_eq!(delivered.len(), batches);
        let shed_count = delivered
            .iter()
            .filter(|d| d.results[0].enrichment_status.get("slow") == Some(&"shed"))
            .inspect(|d| assert_eq!(owner(d), None))
            .count();
        let enriched = delivered
            .iter()
            .filter(|d| owner(d).is_some_and(|o| o.is_string()))
            .count();
        assert_eq!(
            shed_count + enriched,
            batches,
            "every batch was enriched or shed"
        );
        assert!(enriched >= slots);
        assert_eq!(calls.load(Ordering::SeqCst), enriched);
    }

    #[tokio::test]
    async fn a_burst_of_fast_batches_is_not_shed() {
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![Box::new(SlowUpstream {
                delay: Duration::ZERO,
                timeout: Duration::from_secs(5),
                scope: Scope::default(),
                calls: Arc::default(),
            })],
            16,
        ));
        let mut intake = EnrichmentIntake::new(false);
        let mut delivered = Vec::new();
        for i in 0..1000 {
            let batch = vec![detection("rule", &format!("user-{i}"))];
            delivered.extend(intake.push(Some(pipeline.clone()), batch, i, 64));
        }
        while !intake.is_empty() {
            delivered.push(intake.next().await.unwrap());
        }
        assert_eq!(delivered.len(), 1000);
        assert!(
            delivered
                .iter()
                .all(|d| owner(d).is_some_and(|o| o.is_string())),
            "a batch was shed although every call is fast"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ordered_intake_keeps_arrival_order_and_stops_when_busy() {
        let timeout = Duration::from_secs(1);
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![Box::new(SlowUpstream {
                delay: timeout / 10,
                timeout,
                scope: Scope::new(vec!["slow-rule".into()], vec![], vec![]).unwrap(),
                calls: Arc::default(),
            })],
            2,
        ));
        let mut intake = EnrichmentIntake::new(true);
        assert!(
            intake
                .push(
                    Some(pipeline.clone()),
                    vec![detection("slow-rule", "a")],
                    0,
                    2
                )
                .is_none()
        );
        assert!(
            intake
                .push(
                    Some(pipeline.clone()),
                    vec![detection("other-rule", "b")],
                    1,
                    2
                )
                .is_none(),
            "a batch no enricher applies to waits its turn"
        );
        assert!(!intake.accepts(2));
        let first = intake.next().await.unwrap();
        let second = intake.next().await.unwrap();
        assert_eq!((first.token, second.token), (0, 1));
        assert_eq!(owner(&first), Some(serde_json::json!("a")));
        assert!(intake.accepts(2));
    }
}
