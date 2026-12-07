//! In-process event source and result sink for embedded daemons.

use std::sync::Arc;
use std::time::Instant;

use rsigma_eval::{EvaluationResult, ProcessResult, TenantId};
use tokio::sync::mpsc;

use super::delivery::{DeliveryScope, IncidentScope, TenantScope};
use super::lines::{LineEncoding, unwritten};
use super::{AckToken, DeliveryContext, EventSource, MAX_LINE_BYTES, SinkFormat};
use crate::error::RuntimeError;
use crate::log_throttle::WarnThrottle;
use crate::metrics::MetricsHook;
use crate::ocsf::OcsfOptions;

/// An event pushed by an embedded host: one or more newline-separated lines,
/// and an optional id that correlation event references report for each of
/// them instead of an id read from the event.
pub struct EmbeddedEvent {
    pub data: Vec<u8>,
    pub event_id: Option<String>,
}

/// A source that reads events pushed by an embedded host.
///
/// Each pushed event is cut into lines one at a time as the daemon reads
/// them, so a large push never fans out into a queue of lines. A line longer
/// than [`MAX_LINE_BYTES`] is dropped, and bytes that are not valid UTF-8 are
/// replaced with U+FFFD, like the stdin source.
pub struct EmbeddedSource {
    receiver: mpsc::Receiver<EmbeddedEvent>,
    current: Option<(EmbeddedEvent, usize)>,
    metrics: Option<Arc<dyn MetricsHook>>,
    too_long_log: WarnThrottle,
}

impl EmbeddedSource {
    pub fn new(receiver: mpsc::Receiver<EmbeddedEvent>) -> Self {
        EmbeddedSource {
            receiver,
            current: None,
            metrics: None,
            too_long_log: WarnThrottle::default(),
        }
    }

    /// Report dropped lines and lines that are not valid UTF-8 through
    /// `metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Option<Arc<dyn MetricsHook>>) -> Self {
        self.metrics = metrics;
        self
    }

    /// The next line of the event being read, or `None` once it is used up.
    fn next_line(&mut self) -> Option<super::RawEvent> {
        loop {
            let (event, offset) = self.current.as_mut()?;
            if *offset >= event.data.len() {
                self.current = None;
                return None;
            }
            let rest = &event.data[*offset..];
            let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
            let line = &rest[..end];
            *offset += end + 1;
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.len() > MAX_LINE_BYTES {
                if let Some(m) = &self.metrics {
                    m.on_input_dropped("embedded", "too_long");
                }
                if let Some(n) = self.too_long_log.record(Instant::now()) {
                    tracing::warn!(
                        max_bytes = MAX_LINE_BYTES,
                        dropped = n,
                        "Dropping over-long embedded lines"
                    );
                }
                continue;
            }
            let text = String::from_utf8_lossy(line);
            if text.trim().is_empty() {
                continue;
            }
            if matches!(text, std::borrow::Cow::Owned(_))
                && let Some(m) = &self.metrics
            {
                m.on_input_invalid_utf8("embedded");
            }
            return Some(super::RawEvent {
                payload: text.into_owned(),
                ack_token: AckToken::Noop,
                tenant: None,
                format: None,
                event_id: event.event_id.clone(),
            });
        }
    }
}

impl EventSource for EmbeddedSource {
    async fn recv(&mut self) -> Option<super::RawEvent> {
        loop {
            if let Some(raw) = self.next_line() {
                return Some(raw);
            }
            self.current = Some((self.receiver.recv().await?, 0));
        }
    }
}

/// A sink that sends each result line to an embedded host.
///
/// Every message holds the bytes the stdout sink writes for one result,
/// without the trailing newline.
pub struct EmbeddedSink {
    sender: mpsc::Sender<Vec<u8>>,
    format: SinkFormat,
    pretty: bool,
    ocsf: OcsfOptions,
    tenant_filter: Option<TenantId>,
}

impl EmbeddedSink {
    pub fn new(sender: mpsc::Sender<Vec<u8>>, format: SinkFormat, pretty: bool) -> Self {
        EmbeddedSink {
            sender,
            format,
            pretty,
            ocsf: OcsfOptions::default(),
            tenant_filter: None,
        }
    }

    #[must_use]
    pub fn with_ocsf_options(mut self, ocsf: OcsfOptions) -> Self {
        self.ocsf = ocsf;
        self
    }

    /// Only deliver results and incidents of `tenant`.
    #[must_use]
    pub fn with_tenant_filter(mut self, tenant: Option<TenantId>) -> Self {
        self.tenant_filter = tenant;
        self
    }

    pub fn format(&self) -> SinkFormat {
        self.format
    }

    pub fn ocsf_options(&self) -> &OcsfOptions {
        &self.ocsf
    }

    fn encoding(&self) -> LineEncoding<'_> {
        LineEncoding {
            format: self.format,
            pretty: self.pretty,
            ocsf: &self.ocsf,
            tenant_filter: self.tenant_filter.as_ref(),
        }
    }

    async fn send_line(&self, line: Vec<u8>) -> Result<(), RuntimeError> {
        self.sender
            .send(line)
            .await
            .map_err(|_| RuntimeError::Permanent("embedded result channel closed".to_string()))
    }

    pub(crate) async fn send_result(
        &mut self,
        result: &ProcessResult,
        ctx: Option<&DeliveryContext>,
    ) -> Result<(), RuntimeError> {
        for line in self.encoding().lines(result, ctx, 0)? {
            self.send_line(line.into_bytes()).await?;
        }
        Ok(())
    }

    pub(crate) async fn send_batch(
        &mut self,
        items: &[(&ProcessResult, &DeliveryContext)],
    ) -> Vec<Result<(), RuntimeError>> {
        let mut outcomes = Vec::with_capacity(items.len());
        for (result, ctx) in items {
            let outcome = self.send_result(result, Some(ctx)).await;
            let failed = outcome.is_err();
            outcomes.push(outcome);
            if failed {
                break;
            }
        }
        outcomes
    }

    pub(crate) async fn send_raw(&mut self, json: &str) -> Result<(), RuntimeError> {
        self.send_line(json.as_bytes().to_vec()).await
    }

    /// Send a pre-serialized line when it belongs to `tenant`.
    pub(crate) async fn send_raw_for_tenant(
        &mut self,
        json: &str,
        tenant: Option<&TenantId>,
    ) -> Result<(), RuntimeError> {
        if let Some(filter) = &self.tenant_filter
            && tenant != Some(filter)
        {
            return Ok(());
        }
        self.send_raw(json).await
    }

    pub(crate) fn delivery_scope(&self) -> Option<Arc<dyn DeliveryScope>> {
        TenantScope::of(self.tenant_filter.as_ref(), IncidentScope::SameTenant)
    }

    /// The results of a delivery the worker gave up on. A send fails only
    /// once the host closed the channel, so none of them reach it.
    pub(crate) fn abandon<'r>(&self, result: &'r ProcessResult) -> Vec<&'r EvaluationResult> {
        unwritten(result, self.tenant_filter.as_ref(), 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{DeliverySink, IncidentEnvelope, Sink};

    async fn read_all(source: &mut EmbeddedSource) -> Vec<super::super::RawEvent> {
        let mut events = Vec::new();
        while let Some(raw) = source.recv().await {
            events.push(raw);
        }
        events
    }

    #[tokio::test]
    async fn source_carries_the_event_id_without_changing_the_payload() {
        let (tx, rx) = mpsc::channel(1);
        tx.send(EmbeddedEvent {
            data: br#"{"EventID":1,"event_id":"theirs"}"#.to_vec(),
            event_id: Some("h1".to_string()),
        })
        .await
        .unwrap();
        drop(tx);
        let events = read_all(&mut EmbeddedSource::new(rx)).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].payload, r#"{"EventID":1,"event_id":"theirs"}"#);
        assert_eq!(events[0].event_id.as_deref(), Some("h1"));
    }

    #[tokio::test]
    async fn source_splits_ndjson_and_skips_blank_lines() {
        let (tx, rx) = mpsc::channel(1);
        tx.send(EmbeddedEvent {
            data: b"{\"a\":1}\r\n\n  \n{\"a\":2}".to_vec(),
            event_id: Some("h2".to_string()),
        })
        .await
        .unwrap();
        drop(tx);
        let events = read_all(&mut EmbeddedSource::new(rx)).await;
        let payloads: Vec<&str> = events.iter().map(|e| e.payload.as_str()).collect();
        assert_eq!(payloads, ["{\"a\":1}", "{\"a\":2}"]);
        assert!(events.iter().all(|e| e.event_id.as_deref() == Some("h2")));
    }

    #[tokio::test]
    async fn source_drops_an_over_long_line() {
        let mut data = b"{\"a\":1}\n".to_vec();
        data.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES + 1));
        data.extend_from_slice(b"\n{\"b\":2}\n");
        let (tx, rx) = mpsc::channel(1);
        tx.send(EmbeddedEvent {
            data,
            event_id: None,
        })
        .await
        .unwrap();
        drop(tx);
        let events = read_all(&mut EmbeddedSource::new(rx)).await;
        let payloads: Vec<&str> = events.iter().map(|e| e.payload.as_str()).collect();
        assert_eq!(payloads, ["{\"a\":1}", "{\"b\":2}"]);
    }

    fn detection(title: &str, tenant: Option<&str>) -> EvaluationResult {
        EvaluationResult {
            header: rsigma_eval::RuleHeader {
                rule_title: title.to_string(),
                rule_id: None,
                tenant_id: tenant.map(|t| TenantId::new(t).unwrap()),
                level: None,
                tags: Vec::new(),
                custom_attributes: Default::default(),
                enrichments: None,
                ruleset: None,
            },
            body: rsigma_eval::ResultBody::Detection(rsigma_eval::DetectionBody {
                matched_selections: Vec::new(),
                matched_fields: Vec::new(),
                event: None,
                evaluation: None,
            }),
            enrichment_status: Default::default(),
            identity_digest: None,
        }
    }

    fn drain(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<String> {
        let mut lines = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            lines.push(String::from_utf8(bytes).unwrap());
        }
        lines
    }

    #[tokio::test]
    async fn sink_sends_one_message_per_result_line() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut sink = Sink::Embedded(EmbeddedSink::new(tx, SinkFormat::Ndjson, false));
        let result: ProcessResult = vec![detection("A", None), detection("B", None)];
        sink.deliver(&result, &DeliveryContext::new())
            .await
            .unwrap();
        let lines = drain(&mut rx);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], serde_json::to_string(&result[0]).unwrap());
        assert_eq!(lines[1], serde_json::to_string(&result[1]).unwrap());
    }

    #[tokio::test]
    async fn sink_honors_the_tenant_filter() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut sink = Sink::Embedded(
            EmbeddedSink::new(tx, SinkFormat::Ndjson, false)
                .with_tenant_filter(Some(TenantId::new("a").unwrap())),
        );
        let result: ProcessResult = vec![detection("A", Some("a")), detection("B", Some("b"))];
        sink.deliver(&result, &DeliveryContext::new())
            .await
            .unwrap();
        let lines = drain(&mut rx);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("\"rule_title\":\"A\""));
        assert_eq!(sink.abandon(&result, &DeliveryContext::new()).len(), 1);
        assert!(sink.scope().is_some());

        let other = IncidentEnvelope::new("{\"incident\":\"b\"}".to_string(), None)
            .with_tenant(Some(TenantId::new("b").unwrap()));
        sink.deliver_incident(&other, &DeliveryContext::new())
            .await
            .unwrap();
        assert!(drain(&mut rx).is_empty());
    }

    #[tokio::test]
    async fn sink_forwards_incidents() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut sink = Sink::Embedded(EmbeddedSink::new(tx, SinkFormat::Ndjson, false));
        let incident = IncidentEnvelope::new("{\"incident_id\":\"i-1\"}".to_string(), None);
        sink.deliver_incident(&incident, &DeliveryContext::new())
            .await
            .unwrap();
        let formatted = crate::io::FormattedIncidentEnvelope::new(IncidentEnvelope::new(
            "{\"incident_id\":\"i-2\"}".to_string(),
            None,
        ));
        sink.deliver_formatted_incident(&formatted, &DeliveryContext::new())
            .await
            .unwrap();
        assert_eq!(
            drain(&mut rx),
            ["{\"incident_id\":\"i-1\"}", "{\"incident_id\":\"i-2\"}"]
        );
    }

    #[tokio::test]
    async fn sink_serializes_with_the_delivery_context() {
        let (tx, mut rx) = mpsc::channel(8);
        let ocsf = OcsfOptions::default();
        let mut sink = Sink::Embedded(
            EmbeddedSink::new(tx, SinkFormat::Ocsf, false).with_ocsf_options(ocsf.clone()),
        );
        let result: ProcessResult = vec![detection("A", None)];
        let ctx = DeliveryContext::new();
        sink.deliver(&result, &ctx).await.unwrap();
        let expected = super::super::serialize_result(
            &result[0],
            SinkFormat::Ocsf,
            false,
            Some((&ctx, 0)),
            &ocsf,
        )
        .unwrap();
        assert_eq!(drain(&mut rx), [expected]);
    }
}
