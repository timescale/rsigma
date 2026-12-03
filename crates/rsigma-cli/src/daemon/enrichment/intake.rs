//! The sink's enrichment intake: which batches it enriches, when it sheds
//! them, and the order it hands them back in.
//!
//! The sink enriches a bounded number of batches at once. A batch that no
//! enricher applies to never waits for one of those slots. Unless delivery
//! is ordered, a batch that does need enrichment waits for a slot at most
//! the pipeline's intake timeout (its `queue_timeout`, or the longest
//! enricher timeout) and is then shed: delivered with status `shed` for each
//! enricher that applies and calls out, after the enrichers that only read
//! memory have run. When the waiting line is full,
//! the batch that has waited longest is shed to make room, so intake never
//! stops for enrichment. Under a flood, as many shed batches run their
//! in-memory enrichers at once as there are slots, the rest queue behind
//! them up to the size of the waiting line, and a batch shed while that
//! queue is full is delivered at once without running any enricher, with
//! status `shed` for every enricher that applies. Ordered delivery keeps
//! arrival order instead, so the sink stops taking batches while every slot
//! is busy.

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
    /// Shed batches whose in-memory enrichers are still running, at most
    /// `slots` of them, and finished ones not yet handed on.
    shedding: FuturesUnordered<JoinHandle<Delivery<T>>>,
    /// Shed batches waiting for one of `shedding` to finish.
    to_shed: VecDeque<Waiting<T>>,
    /// Shed batches delivered without running any enricher.
    flooded: VecDeque<Delivery<T>>,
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
            shedding: FuturesUnordered::new(),
            to_shed: VecDeque::new(),
            flooded: VecDeque::new(),
            slots: 1,
            sleep: None,
        }
    }

    pub(crate) fn ordered(&self) -> bool {
        matches!(self.running, Running::Ordered(_))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.running.len() == 0
            && self.waiting.is_empty()
            && self.shedding.is_empty()
            && self.to_shed.is_empty()
            && self.flooded.is_empty()
    }

    /// Whether the sink should take another batch now, with `slots`
    /// batches enriched at once.
    pub(crate) fn accepts(&self, slots: usize) -> bool {
        !self.ordered() || self.running.len() < slots
    }

    /// Take a batch. Returns it at once when nothing needs to enrich it.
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
        if self.waiting.len() >= self.slots.saturating_mul(WAITING_PER_SLOT)
            && let Some(oldest) = self.waiting.pop_front()
        {
            self.shed(oldest);
        }
        let queued = Instant::now();
        self.waiting.push_back(Waiting {
            results,
            token,
            deadline: queued + pipeline.intake_timeout(),
            pipeline,
            queued,
        });
        None
    }

    fn shed(&mut self, waiting: Waiting<T>) {
        if self.shed_tasks_running() < self.slots {
            self.spawn_shed(waiting);
        } else if self.to_shed.len() < self.slots.saturating_mul(WAITING_PER_SLOT) {
            self.to_shed.push_back(waiting);
        } else {
            let Waiting {
                mut results,
                token,
                pipeline,
                queued,
                ..
            } = waiting;
            pipeline.shed_all(&mut results, queued.elapsed());
            self.flooded.push_back(Delivery {
                results,
                token,
                enriched: true,
            });
        }
    }

    fn spawn_shed(&mut self, waiting: Waiting<T>) {
        let Waiting {
            mut results,
            token,
            pipeline,
            queued,
            ..
        } = waiting;
        let waited = queued.elapsed();
        self.shedding.push(tokio::spawn(async move {
            pipeline.shed(&mut results, waited).await;
            Delivery {
                results,
                token,
                enriched: true,
            }
        }));
    }

    /// Shed tasks still running. A finished one stays in `shedding` until
    /// `next` hands its batch on.
    fn shed_tasks_running(&self) -> usize {
        self.shedding
            .iter()
            .filter(|task| !task.is_finished())
            .count()
    }

    /// Start queued shed batches while fewer than `slots` run.
    fn promote_shed(&mut self) {
        while self.shed_tasks_running() < self.slots {
            let Some(waiting) = self.to_shed.pop_front() else {
                break;
            };
            self.spawn_shed(waiting);
        }
    }

    /// The next batch ready for the sinks: one whose enrichment finished, or
    /// one shed after waiting out its intake timeout or to make room in the
    /// waiting line. Pends while there is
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
            self.promote_shed();
            if let Some(flooded) = self.flooded.pop_front() {
                return Poll::Ready(Ok(flooded));
            }
            if let Poll::Ready(Some(done)) = self.running.poll_next(cx) {
                return Poll::Ready(done);
            }
            if let Poll::Ready(Some(done)) = Pin::new(&mut self.shedding).poll_next(cx) {
                self.promote_shed();
                return Poll::Ready(done);
            }
            let Some(deadline) = self.waiting.front().map(|w| w.deadline) else {
                self.sleep = None;
                return Poll::Pending;
            };
            if deadline <= Instant::now() {
                let waiting = self.waiting.pop_front().expect("a waiting batch");
                self.shed(waiting);
                continue;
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
            identity_digest: None,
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
        assert!(delivered.is_empty());
        for _ in 0..16 {
            delivered.push(intake.next().await.unwrap());
        }
        let mut made_room: Vec<usize> = delivered.iter().map(|d| d.token).collect();
        made_room.sort_unstable();
        assert!(
            made_room.into_iter().eq(slots..slots + 16),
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

    fn field<'a>(result: &'a EvaluationResult, name: &str) -> Option<&'a serde_json::Value> {
        result.header.enrichments.as_ref().and_then(|m| m.get(name))
    }

    fn runbook() -> Box<dyn Enricher> {
        Box::new(rsigma_runtime::TemplateEnricher::new(
            "runbook".into(),
            EnricherKind::Detection,
            "runbook".into(),
            "https://wiki/${detection.rule.id}".into(),
            Duration::from_secs(5),
            rsigma_runtime::OnError::Skip,
            Scope::default(),
        ))
    }

    fn assets() -> Box<dyn Enricher> {
        let cache = Arc::new(rsigma_runtime::SourceCache::new());
        cache.store("assets", &serde_json::json!({"owner": "it"}));
        Box::new(rsigma_runtime::LookupEnricher::new(
            "assets".into(),
            EnricherKind::Detection,
            "assets".into(),
            "assets".into(),
            None,
            None,
            Duration::from_secs(5),
            rsigma_runtime::OnError::Skip,
            Scope::default(),
            cache,
        ))
    }

    /// Push `batches` single-detection batches of `rule` through an intake
    /// with one slot and drain it.
    async fn saturate(
        pipeline: &Arc<EnrichmentPipeline>,
        rules: impl Fn(usize) -> &'static str,
        batches: usize,
    ) -> Vec<Delivery<usize>> {
        let mut intake = EnrichmentIntake::new(false);
        let mut delivered = Vec::new();
        for i in 0..batches {
            let batch = vec![detection(rules(i), &format!("user-{i}"))];
            delivered.extend(intake.push(Some(pipeline.clone()), batch, i, 1));
        }
        while !intake.is_empty() {
            delivered.push(intake.next().await.unwrap());
        }
        assert_eq!(delivered.len(), batches);
        delivered
    }

    #[tokio::test(start_paused = true)]
    async fn shed_keeps_template_and_lookup_fields() {
        let timeout = Duration::from_secs(1);
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![
                Box::new(SlowUpstream {
                    delay: timeout * 9 / 10,
                    timeout,
                    scope: Scope::default(),
                    calls: Arc::default(),
                }),
                runbook(),
                assets(),
            ],
            1,
        ));
        let delivered = saturate(&pipeline, |_| "slow-rule", 2 + WAITING_PER_SLOT + 8).await;
        let shed: Vec<&EvaluationResult> = delivered
            .iter()
            .map(|d| &d.results[0])
            .filter(|r| !r.enrichment_status.is_empty())
            .collect();
        assert!(!shed.is_empty(), "the saturated intake shed some batches");
        for result in shed {
            assert_eq!(
                result.enrichment_status,
                std::collections::BTreeMap::from([("slow".to_string(), "shed")]),
                "only the enricher that calls out is shed"
            );
            assert_eq!(field(result, "owner"), None);
            assert_eq!(
                field(result, "runbook"),
                Some(&serde_json::json!("https://wiki/slow-rule"))
            );
            assert_eq!(
                field(result, "assets"),
                Some(&serde_json::json!({"owner": "it"}))
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn in_memory_only_batch_never_shed() {
        let timeout = Duration::from_secs(1);
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![
                Box::new(SlowUpstream {
                    delay: timeout * 9 / 10,
                    timeout,
                    scope: Scope::new(vec!["slow-rule".into()], vec![], vec![]).unwrap(),
                    calls: Arc::default(),
                }),
                runbook(),
                assets(),
            ],
            1,
        ));
        let rule = |i: usize| {
            if i.is_multiple_of(2) {
                "slow-rule"
            } else {
                "memory-rule"
            }
        };
        // In-memory-only batches below the flood line; shed_bound_full_delivers_marked_without_running covers the flood line.
        let batches = 2 * (2 + WAITING_PER_SLOT + 8);
        let mut intake = EnrichmentIntake::new(false);
        let mut delivered = Vec::new();
        for i in 0..batches {
            let batch = vec![detection(rule(i), &format!("user-{i}"))];
            delivered.extend(intake.push(Some(pipeline.clone()), batch, i, 1));
            tokio::task::yield_now().await;
        }
        while !intake.is_empty() {
            delivered.push(intake.next().await.unwrap());
        }
        assert_eq!(delivered.len(), batches);
        assert!(
            delivered
                .iter()
                .any(|d| d.results[0].enrichment_status.get("slow") == Some(&"shed")),
            "the saturated intake shed some batches"
        );
        for delivery in delivered.iter().filter(|d| rule(d.token) == "memory-rule") {
            let result = &delivery.results[0];
            assert!(result.enrichment_status.is_empty(), "{result:?}");
            assert_eq!(
                field(result, "runbook"),
                Some(&serde_json::json!("https://wiki/memory-rule"))
            );
            assert_eq!(
                field(result, "assets"),
                Some(&serde_json::json!({"owner": "it"}))
            );
        }
    }

    /// Reads memory only, and records each user it ran for.
    struct Recorder {
        ran: Arc<std::sync::Mutex<Vec<String>>>,
        scope: Scope,
    }

    #[async_trait::async_trait]
    impl Enricher for Recorder {
        fn kind(&self) -> EnricherKind {
            EnricherKind::Detection
        }
        fn id(&self) -> &str {
            "recorder"
        }
        fn inject_field(&self) -> &str {
            "recorded"
        }
        fn scope(&self) -> &Scope {
            &self.scope
        }
        fn calls_out(&self) -> bool {
            false
        }
        async fn enrich(&self, result: &mut EvaluationResult) -> Result<(), EnrichError> {
            self.ran.lock().unwrap().push(user(result).to_string());
            rsigma_runtime::enrichment::inject_enrichment(result, "recorded", true.into());
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shed_tasks_bounded_under_flood() {
        let timeout = Duration::from_secs(1);
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![
                Box::new(SlowUpstream {
                    delay: timeout * 9 / 10,
                    timeout,
                    scope: Scope::default(),
                    calls: Arc::default(),
                }),
                runbook(),
            ],
            2,
        ));
        let slots = 2;
        let batches = 20 * slots * WAITING_PER_SLOT;
        let mut intake = EnrichmentIntake::new(false);
        let mut delivered = Vec::new();
        for i in 0..batches {
            let batch = vec![detection("slow-rule", &format!("user-{i}"))];
            delivered.extend(intake.push(Some(pipeline.clone()), batch, i, slots));
            assert!(intake.running.len() <= slots);
            assert!(
                intake.shed_tasks_running() <= slots,
                "{} shed tasks after batch {i}",
                intake.shed_tasks_running()
            );
        }
        while !intake.is_empty() {
            delivered.push(intake.next().await.unwrap());
            assert!(intake.running.len() <= slots);
            assert!(intake.shed_tasks_running() <= slots);
        }
        assert_eq!(delivered.len(), batches);
    }

    #[tokio::test(start_paused = true)]
    async fn shed_bound_full_delivers_marked_without_running() {
        let timeout = Duration::from_secs(1);
        let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pipeline = Arc::new(EnrichmentPipeline::new(
            vec![
                Box::new(SlowUpstream {
                    delay: timeout * 9 / 10,
                    timeout,
                    scope: Scope::default(),
                    calls: Arc::default(),
                }),
                Box::new(Recorder {
                    ran: ran.clone(),
                    scope: Scope::default(),
                }),
            ],
            1,
        ));
        let slots = 1;
        // One running batch, a full waiting line, one shed task and a full
        // queue of shed batches; every batch after that floods.
        let filled = 2 * slots + 2 * slots * WAITING_PER_SLOT;
        let flooded = 8;
        let mut intake = EnrichmentIntake::new(false);
        let mut delivered = Vec::new();
        for i in 0..filled + flooded {
            let batch = vec![detection("slow-rule", &format!("user-{i}"))];
            delivered.extend(intake.push(Some(pipeline.clone()), batch, i, slots));
            assert!(intake.running.len() <= slots);
            assert!(intake.shed_tasks_running() <= slots);
        }
        assert!(delivered.is_empty());

        let sent = Instant::now();
        for _ in 0..flooded {
            delivered.push(intake.next().await.unwrap());
        }
        assert_eq!(
            sent.elapsed(),
            Duration::ZERO,
            "a flooded batch is delivered at once"
        );
        while !intake.is_empty() {
            delivered.push(intake.next().await.unwrap());
            assert!(intake.shed_tasks_running() <= slots);
        }
        assert_eq!(delivered.len(), filled + flooded);

        let ran = ran.lock().unwrap().clone();
        let marked = std::collections::BTreeMap::from([
            ("recorder".to_string(), "shed"),
            ("slow".to_string(), "shed"),
        ]);
        let unrun: Vec<&Delivery<usize>> = delivered
            .iter()
            .filter(|d| d.results[0].enrichment_status == marked)
            .collect();
        assert_eq!(unrun.len(), flooded, "the batches past the queue flood");
        for delivery in &delivered[..flooded] {
            assert_eq!(delivery.results[0].enrichment_status, marked);
        }
        for delivery in unrun {
            let result = &delivery.results[0];
            assert!(delivery.enriched);
            assert_eq!(field(result, "recorded"), None);
            assert_eq!(field(result, "owner"), None);
            assert!(!ran.iter().any(|u| u == user(result)), "{result:?}");
        }
        assert_eq!(
            ran.len(),
            filled,
            "every other batch ran the in-memory enricher"
        );
    }
}
