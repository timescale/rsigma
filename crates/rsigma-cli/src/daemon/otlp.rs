//! OTLP log intake shared by `POST /v1/logs` and the gRPC `LogsService`.
//!
//! Both transports read and decode a request before it takes one of the
//! [`MAX_CONCURRENT_REQUESTS`] shared slots, so a client that sends its body
//! slowly holds none; a request that waits longer than [`SLOT_WAIT`] for a
//! slot is refused as busy. While a body is received and decoded, its bytes
//! count against a shared [`MAX_RECEIVING_BYTES`] budget, so the bodies in
//! flight cannot hold more memory than that. They refuse a request with more log records than
//! the configured limit before it is decoded (and again after, from the
//! decoded request), and flatten records within [`OtlpLimits`], yielding to
//! other tasks as they go and reporting the records they reject as an OTLP
//! partial success. The gRPC server checks the bearer token and tenancy from
//! the request headers before it reads the body.

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http;
use prost::Message;
use rsigma_eval::TenantId;
use rsigma_runtime::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
    LogRecordConverter, MetricsHook, OtlpLimits, RawEvent, RejectedRecords, count_log_records,
    log_record_count,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tonic::Status;
use tonic::codec::{Codec, CompressionEncoding, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::codegen::{BoxFuture, Service, StdError};
use tonic::server::{NamedService, UnaryService};
use tracing::Instrument;

use super::auth::{ApiAuth, AuthIdentity, IngestRefusal, authorize_ingest};
use super::metrics::Metrics;

/// Most OTLP requests, over both transports together, that are converted
/// and forwarded at once. A request takes a slot once its body is read and
/// decoded.
pub(crate) const MAX_CONCURRENT_REQUESTS: usize = 16;

/// How long a decoded request waits for a slot before it is refused as busy
/// (HTTP 503 with `Retry-After`, gRPC `UNAVAILABLE`), both of which OTLP
/// exporters retry.
pub(crate) const SLOT_WAIT: Duration = Duration::from_secs(2);

/// Bytes of OTLP request bodies held while they are received and decoded,
/// over both transports together. A request whose next chunk would pass it
/// waits up to [`SLOT_WAIT`] for room, then is refused as busy.
pub(crate) const MAX_RECEIVING_BYTES: usize = 64 * 1024 * 1024;

/// Largest OTLP/HTTP request body as sent, before decompression.
pub(crate) const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Records converted, accepted or rejected, between two yields to other
/// tasks.
const YIELD_EVERY_RECORDS: usize = 64;

/// Bytes built between two yields to other tasks.
const YIELD_EVERY_BYTES: usize = 256 * 1024;

/// Largest OTLP request after decompression, on both transports. Matches
/// tonic's default decoded-message limit.
pub(crate) const MAX_DECODED_BYTES: usize = 4 * 1024 * 1024;

/// The gRPC method this server answers.
const EXPORT_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

/// Records a request forwarded to the engine and the ones it rejected.
pub(crate) struct Forwarded {
    pub accepted: u64,
    pub rejected: RejectedRecords,
}

/// The engine's event channel closed while a request was being forwarded.
pub(crate) struct ChannelClosed;

/// Flatten a request's records within `limits` and forward them to the
/// engine one at a time, counting accepted and rejected records.
pub(crate) async fn forward_records(
    request: &ExportLogsServiceRequest,
    tenant: Option<&TenantId>,
    limits: OtlpLimits,
    tx: &mpsc::Sender<RawEvent>,
    metrics: &Metrics,
    transport: &'static str,
) -> Result<Forwarded, ChannelClosed> {
    let mut converter = LogRecordConverter::new(request, tenant, limits);
    let mut accepted = 0u64;
    let mut outcome = Ok(());
    let (mut records, mut yielded_at) = (0usize, 0usize);
    while let Some(step) = converter.next_record() {
        records += 1;
        if records % YIELD_EVERY_RECORDS == 0
            || converter.spent_bytes() - yielded_at >= YIELD_EVERY_BYTES
        {
            yielded_at = converter.spent_bytes();
            tokio::task::yield_now().await;
        }
        let Some(event) = step else {
            continue;
        };
        if send_counting_back_pressure(tx, event, metrics)
            .await
            .is_err()
        {
            outcome = Err(ChannelClosed);
            break;
        }
        metrics.on_input_queue_depth_change(1);
        accepted += 1;
    }
    metrics.otlp_log_records.inc_by(accepted);
    let rejected = converter.rejected();
    for (reason, count) in [
        ("too_large", rejected.too_large),
        ("over_budget", rejected.over_budget),
    ] {
        if count > 0 {
            metrics
                .otlp_rejected_log_records
                .with_label_values(&[transport, reason])
                .inc_by(count);
        }
    }
    if rejected.total() > 0 {
        tracing::warn!(
            transport,
            accepted,
            too_large = rejected.too_large,
            over_budget = rejected.over_budget,
            "OTLP log records rejected"
        );
    }
    outcome.map(|()| Forwarded { accepted, rejected })
}

/// Forward one OTLP event to the engine, counting a full channel as
/// back-pressure before waiting for room.
async fn send_counting_back_pressure(
    tx: &mpsc::Sender<RawEvent>,
    event: RawEvent,
    metrics: &Metrics,
) -> Result<(), mpsc::error::SendError<RawEvent>> {
    match tx.try_send(event) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(event)) => {
            metrics.on_back_pressure();
            tx.send(event).await
        }
        Err(mpsc::error::TrySendError::Closed(event)) => Err(mpsc::error::SendError(event)),
    }
}

/// The OTLP partial success that reports `rejected`, or `None` when every
/// record was accepted.
pub(crate) fn partial_success(
    rejected: RejectedRecords,
    limits: &OtlpLimits,
) -> Option<ExportLogsPartialSuccess> {
    if rejected.total() == 0 {
        return None;
    }
    let mut reasons = Vec::new();
    if rejected.too_large > 0 {
        reasons.push(format!(
            "{} larger than {} bytes once flattened",
            rejected.too_large, limits.max_record_bytes
        ));
    }
    if rejected.over_budget > 0 {
        reasons.push(format!(
            "{} past the {}-byte limit for one request",
            rejected.over_budget, limits.max_request_bytes
        ));
    }
    Some(ExportLogsPartialSuccess {
        rejected_log_records: i64::try_from(rejected.total()).unwrap_or(i64::MAX),
        error_message: format!("rejected log records: {}", reasons.join(", ")),
    })
}

/// The message of a request refused for carrying more than `max` records.
pub(crate) fn too_many_records_message(records: usize, max: usize) -> String {
    format!("request carries {records} log records, more than the limit of {max}")
}

/// Take one of the shared OTLP request slots, waiting at most
/// [`SLOT_WAIT`]. `None` when every slot stayed busy.
pub(crate) async fn acquire_slot(permits: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    tokio::time::timeout(SLOT_WAIT, permits.clone().acquire_owned())
        .await
        .ok()?
        .ok()
}

/// Why an OTLP/HTTP body was not read.
#[derive(Debug)]
pub(crate) enum BodyRefusal {
    /// The body is over [`MAX_HTTP_BODY_BYTES`].
    TooLarge,
    /// The receive budget stayed full for [`SLOT_WAIT`].
    Busy,
    /// The client failed or stalled while sending it.
    Read(String),
}

/// Take `bytes` of the receive budget, waiting at most [`SLOT_WAIT`].
async fn take_budget(budget: &Arc<Semaphore>, bytes: usize) -> Option<OwnedSemaphorePermit> {
    let bytes = u32::try_from(bytes).ok()?;
    if let Ok(permit) = budget.clone().try_acquire_many_owned(bytes) {
        return Some(permit);
    }
    tokio::time::timeout(SLOT_WAIT, budget.clone().acquire_many_owned(bytes))
        .await
        .ok()?
        .ok()
}

/// Read an OTLP/HTTP body, charging every chunk to `budget` as it arrives.
/// Returns the body with the budget it holds, which the caller releases once
/// the body is decoded.
pub(crate) async fn read_body(
    body: axum::body::Body,
    content_length: Option<u64>,
    budget: &Arc<Semaphore>,
) -> Result<(prost::bytes::Bytes, Option<OwnedSemaphorePermit>), BodyRefusal> {
    use futures_util::StreamExt;

    if content_length.is_some_and(|len| len > MAX_HTTP_BODY_BYTES as u64) {
        return Err(BodyRefusal::TooLarge);
    }
    let mut held: Option<OwnedSemaphorePermit> = None;
    let mut buf = prost::bytes::BytesMut::new();
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|e| BodyRefusal::Read(e.to_string()))?;
        if buf.len() + chunk.len() > MAX_HTTP_BODY_BYTES {
            return Err(BodyRefusal::TooLarge);
        }
        if !chunk.is_empty() {
            let permit = take_budget(budget, chunk.len())
                .await
                .ok_or(BodyRefusal::Busy)?;
            match held.as_mut() {
                Some(held) => held.merge(permit),
                None => held = Some(permit),
            }
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((buf.freeze(), held))
}

/// A gRPC request body that charges every data frame to the shared receive
/// budget as it arrives, and fails the request with `UNAVAILABLE` when the
/// budget stays full for [`SLOT_WAIT`]. The budget is released when the body
/// is dropped, once the message is decoded.
struct BudgetedBody<B: hyper::body::Body> {
    inner: B,
    budget: Arc<Semaphore>,
    metrics: Arc<Metrics>,
    held: Option<OwnedSemaphorePermit>,
    waiting: Option<(hyper::body::Frame<B::Data>, PendingBudget)>,
}

type PendingBudget = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    Result<OwnedSemaphorePermit, tokio::sync::AcquireError>,
                    tokio::time::error::Elapsed,
                >,
            > + Send,
    >,
>;

impl<B: hyper::body::Body> BudgetedBody<B> {
    fn new(inner: B, budget: Arc<Semaphore>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            budget,
            metrics,
            held: None,
            waiting: None,
        }
    }

    fn keep(&mut self, permit: OwnedSemaphorePermit) {
        match self.held.as_mut() {
            Some(held) => held.merge(permit),
            None => self.held = Some(permit),
        }
    }
}

impl<B> hyper::body::Body for BudgetedBody<B>
where
    B: hyper::body::Body + Unpin,
    B::Data: Send + Unpin,
    B::Error: Into<StdError>,
{
    type Data = B::Data;
    type Error = StdError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use prost::bytes::Buf;

        let this = &mut *self;
        loop {
            if let Some((_, pending)) = this.waiting.as_mut() {
                let acquired = match pending.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(acquired) => acquired,
                };
                let (frame, _) = this.waiting.take().expect("waiting");
                return match acquired {
                    Ok(Ok(permit)) => {
                        this.keep(permit);
                        Poll::Ready(Some(Ok(frame)))
                    }
                    _ => {
                        this.metrics
                            .otlp_errors
                            .with_label_values(&["grpc", "busy"])
                            .inc();
                        Poll::Ready(Some(Err(Box::new(Status::unavailable(busy_message())))))
                    }
                };
            }
            let frame = match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into()))),
                Poll::Ready(Some(Ok(frame))) => frame,
            };
            let len = frame.data_ref().map_or(0, Buf::remaining);
            if len == 0 {
                return Poll::Ready(Some(Ok(frame)));
            }
            let Ok(bytes) = u32::try_from(len) else {
                return Poll::Ready(Some(Err(Box::new(Status::resource_exhausted(
                    "OTLP request frame is too large",
                )))));
            };
            if let Ok(permit) = this.budget.clone().try_acquire_many_owned(bytes) {
                this.keep(permit);
                return Poll::Ready(Some(Ok(frame)));
            }
            let pending: PendingBudget = Box::pin(tokio::time::timeout(
                SLOT_WAIT,
                this.budget.clone().acquire_many_owned(bytes),
            ));
            this.waiting = Some((frame, pending));
        }
    }

    fn is_end_stream(&self) -> bool {
        self.waiting.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// The message of a request refused because every slot stayed busy.
pub(crate) fn busy_message() -> String {
    format!(
        "every OTLP request slot stayed busy for {}s; retry later",
        SLOT_WAIT.as_secs()
    )
}

/// Handles one decoded `Export` call.
pub(crate) struct OtlpLogsGrpcService {
    pub event_tx: mpsc::Sender<RawEvent>,
    pub metrics: Arc<Metrics>,
    pub limits: OtlpLimits,
    /// Whether tenancy is enabled, so every request must carry a tenant.
    pub tenancy: bool,
}

impl OtlpLogsGrpcService {
    async fn export(
        &self,
        request: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, Status> {
        let tenant = if self.tenancy {
            let tenant = request
                .extensions()
                .get::<AuthIdentity>()
                .filter(|identity| !identity.all_tenants)
                .and_then(|identity| identity.tenant.clone());
            match tenant {
                Some(tenant) => Some(tenant),
                None => {
                    self.metrics
                        .api_auth_failures
                        .with_label_values(&["forbidden"])
                        .inc();
                    self.metrics.on_tenant_rejected("otlp_grpc", "no_tenant");
                    return Err(Status::permission_denied(
                        "tenancy is enabled; the token must name exactly one tenant to ingest",
                    ));
                }
            }
        } else {
            None
        };
        let span = tracing::debug_span!("otlp_ingest", transport = "grpc", encoding = "protobuf");
        async move {
            self.metrics
                .otlp_requests
                .with_label_values(&["grpc", "protobuf"])
                .inc();
            let request = request.into_inner();
            let records = log_record_count(&request);
            if records > self.limits.max_records {
                self.metrics
                    .otlp_errors
                    .with_label_values(&["grpc", "too_many_records"])
                    .inc();
                return Err(Status::resource_exhausted(too_many_records_message(
                    records,
                    self.limits.max_records,
                )));
            }
            let forwarded = forward_records(
                &request,
                tenant.as_ref(),
                self.limits,
                &self.event_tx,
                &self.metrics,
                "grpc",
            )
            .await
            .map_err(|ChannelClosed| {
                self.metrics
                    .otlp_errors
                    .with_label_values(&["grpc", "channel_closed"])
                    .inc();
                Status::unavailable("event channel closed")
            })?;
            tracing::debug!(record_count = forwarded.accepted, "OTLP logs ingested");
            Ok(tonic::Response::new(ExportLogsServiceResponse {
                partial_success: partial_success(forwarded.rejected, &self.limits),
            }))
        }
        .instrument(span)
        .await
    }
}

/// The gRPC `LogsService` server.
///
/// Unlike the generated server it authenticates from the request headers
/// before the body is read; it refuses a message over [`MAX_DECODED_BYTES`]
/// (compressed or not) and one with more log records than
/// [`OtlpLimits::max_records`] before decoding it, and takes one of the
/// shared request slots only once the message is decoded.
#[derive(Clone)]
pub(crate) struct OtlpGrpcServer {
    service: Arc<OtlpLogsGrpcService>,
    auth: Option<Arc<ApiAuth>>,
    permits: Arc<Semaphore>,
    receiving: Arc<Semaphore>,
}

impl OtlpGrpcServer {
    pub(crate) fn new(
        service: OtlpLogsGrpcService,
        auth: Option<ApiAuth>,
        permits: Arc<Semaphore>,
        receiving: Arc<Semaphore>,
    ) -> Self {
        Self {
            service: Arc::new(service),
            auth: auth.map(Arc::new),
            permits,
            receiving,
        }
    }
}

impl NamedService for OtlpGrpcServer {
    const NAME: &'static str = "opentelemetry.proto.collector.logs.v1.LogsService";
}

impl<B> Service<http::Request<B>> for OtlpGrpcServer
where
    B: tonic::codegen::Body + Send + Unpin + 'static,
    B::Data: Send + Unpin,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        if request.uri().path() != EXPORT_PATH {
            return Box::pin(async { Ok(Status::unimplemented("").into_http()) });
        }
        if let Some(auth) = &self.auth {
            let authorization = request
                .headers()
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            match authorize_ingest(
                auth,
                self.service.tenancy,
                &self.service.metrics,
                "otlp_grpc",
                authorization,
            ) {
                Ok(identity) => {
                    request.extensions_mut().insert(identity);
                }
                Err(refusal) => {
                    let status = refusal_status(refusal);
                    return Box::pin(async move { Ok(status.into_http()) });
                }
            }
        }
        let service = self.service.clone();
        let permits = self.permits.clone();
        let receiving = self.receiving.clone();
        let metrics = self.service.metrics.clone();
        let request = request.map(|body| BudgetedBody::new(body, receiving, metrics));
        Box::pin(async move {
            let codec = LogsCodec {
                max_records: service.limits.max_records,
                metrics: service.metrics.clone(),
            };
            let mut grpc = tonic::server::Grpc::new(codec)
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_DECODED_BYTES);
            Ok(grpc.unary(Export { service, permits }, request).await)
        })
    }
}

fn refusal_status(refusal: IngestRefusal) -> Status {
    match refusal {
        IngestRefusal::Unauthorized => Status::unauthenticated("missing or invalid bearer token"),
        IngestRefusal::Forbidden { .. } => {
            Status::permission_denied("token lacks required permission 'events:ingest'")
        }
        IngestRefusal::NoTenant => Status::permission_denied(
            "tenancy is enabled; the token must name exactly one tenant to ingest",
        ),
    }
}

/// Runs one decoded `Export` call within a shared request slot.
struct Export {
    service: Arc<OtlpLogsGrpcService>,
    permits: Arc<Semaphore>,
}

impl UnaryService<ExportLogsServiceRequest> for Export {
    type Response = ExportLogsServiceResponse;
    type Future = BoxFuture<tonic::Response<Self::Response>, Status>;

    fn call(&mut self, request: tonic::Request<ExportLogsServiceRequest>) -> Self::Future {
        let service = self.service.clone();
        let permits = self.permits.clone();
        Box::pin(async move {
            let Some(_slot) = acquire_slot(&permits).await else {
                service
                    .metrics
                    .otlp_errors
                    .with_label_values(&["grpc", "busy"])
                    .inc();
                return Err(Status::unavailable(busy_message()));
            };
            service.export(request).await
        })
    }
}

/// Protobuf codec for `Export` that counts a message's log records before
/// decoding it.
struct LogsCodec {
    max_records: usize,
    metrics: Arc<Metrics>,
}

impl Codec for LogsCodec {
    type Encode = ExportLogsServiceResponse;
    type Decode = ExportLogsServiceRequest;
    type Encoder = ResponseEncoder;
    type Decoder = RequestDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        ResponseEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RequestDecoder {
            max_records: self.max_records,
            metrics: self.metrics.clone(),
        }
    }
}

struct ResponseEncoder;

impl Encoder for ResponseEncoder {
    type Item = ExportLogsServiceResponse;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        item.encode(dst)
            .map_err(|e| Status::internal(format!("encoding the response failed: {e}")))
    }
}

struct RequestDecoder {
    max_records: usize,
    metrics: Arc<Metrics>,
}

impl RequestDecoder {
    fn decode_bytes(&self, bytes: &[u8]) -> Result<ExportLogsServiceRequest, Status> {
        if let Some(records) = count_log_records(bytes)
            && records > self.max_records
        {
            self.metrics
                .otlp_errors
                .with_label_values(&["grpc", "too_many_records"])
                .inc();
            return Err(Status::resource_exhausted(too_many_records_message(
                records,
                self.max_records,
            )));
        }
        ExportLogsServiceRequest::decode(bytes).map_err(|e| {
            self.metrics
                .otlp_errors
                .with_label_values(&["grpc", "decode"])
                .inc();
            Status::internal(e.to_string())
        })
    }
}

impl Decoder for RequestDecoder {
    type Item = ExportLogsServiceRequest;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Status> {
        use prost::bytes::Buf;
        let request = if src.chunk().len() == src.remaining() {
            let request = self.decode_bytes(src.chunk())?;
            src.advance(src.remaining());
            request
        } else {
            let bytes = src.copy_to_bytes(src.remaining());
            self.decode_bytes(&bytes)?
        };
        Ok(Some(request))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::body::Body;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use tower::ServiceExt;

    use super::*;
    use crate::daemon::auth::TokenSpec;

    fn auth_table() -> ApiAuth {
        let tokens = [
            TokenSpec {
                name: "shipper".into(),
                role: Some("ingest".into()),
                permissions: None,
                token_env: "SHIPPER".into(),
                tenant: None,
                all_tenants: false,
            },
            TokenSpec {
                name: "viewer".into(),
                role: Some("reader".into()),
                permissions: None,
                token_env: "VIEWER".into(),
                tenant: None,
                all_tenants: false,
            },
        ];
        ApiAuth::build(&[], &tokens, &[], |key| match key {
            "SHIPPER" => Some("ship-secret".into()),
            "VIEWER" => Some("view-secret".into()),
            _ => None,
        })
        .unwrap()
    }

    struct Harness {
        server: OtlpGrpcServer,
        events: mpsc::Receiver<RawEvent>,
        metrics: Arc<Metrics>,
    }

    fn harness(auth: Option<ApiAuth>, limits: OtlpLimits, channel: usize) -> Harness {
        let (event_tx, events) = mpsc::channel(channel);
        let metrics = Arc::new(Metrics::new());
        let server = OtlpGrpcServer::new(
            OtlpLogsGrpcService {
                event_tx,
                metrics: metrics.clone(),
                limits,
                tenancy: false,
            },
            auth,
            Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            Arc::new(Semaphore::new(MAX_RECEIVING_BYTES)),
        );
        Harness {
            server,
            events,
            metrics,
        }
    }

    fn records(n: usize) -> ExportLogsServiceRequest {
        ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![KeyValue {
                        key: "service.name".into(),
                        value: Some(AnyValue {
                            value: Some(any_value::Value::StringValue("svc".into())),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                scope_logs: vec![ScopeLogs {
                    log_records: (0..n)
                        .map(|i| LogRecord {
                            body: Some(AnyValue {
                                value: Some(any_value::Value::StringValue(format!("event-{i}"))),
                            }),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
    }

    /// One gRPC frame holding `message`, gzip-compressed when `gzip` is set.
    fn frame(message: &[u8], gzip: bool) -> Vec<u8> {
        let payload = if gzip {
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(message).unwrap();
            enc.finish().unwrap()
        } else {
            message.to_vec()
        };
        let mut out = vec![u8::from(gzip)];
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    /// A request whose body records whether anything read it.
    fn request(
        token: Option<&str>,
        body: Vec<u8>,
        gzip: bool,
    ) -> (http::Request<Body>, Arc<AtomicBool>) {
        let read = Arc::new(AtomicBool::new(false));
        let flag = read.clone();
        let mut body = Some(bytes::Bytes::from(body));
        let stream = futures::stream::poll_fn(move |_| {
            flag.store(true, Ordering::SeqCst);
            Poll::Ready(body.take().map(Ok::<_, std::io::Error>))
        });
        let mut builder = http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost{EXPORT_PATH}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        if gzip {
            builder = builder.header("grpc-encoding", "gzip");
        }
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        (builder.body(Body::from_stream(stream)).unwrap(), read)
    }

    fn grpc_status(response: &http::Response<tonic::body::Body>) -> Option<i32> {
        response
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
    }

    #[tokio::test]
    async fn an_unauthenticated_maximum_size_gzip_message_is_refused_unread() {
        let h = harness(Some(auth_table()), OtlpLimits::default(), 8);
        let body = frame(&vec![0u8; MAX_DECODED_BYTES], true);
        let (req, read) = request(None, body, true);
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::Unauthenticated as i32)
        );
        assert!(!read.load(Ordering::SeqCst), "the body must not be read");
        assert_eq!(
            h.metrics
                .api_auth_failures
                .with_label_values(&["unauthorized"])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn a_token_without_ingest_is_refused_unread() {
        let h = harness(Some(auth_table()), OtlpLimits::default(), 8);
        let (req, read) = request(
            Some("view-secret"),
            frame(&records(1).encode_to_vec(), false),
            false,
        );
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::PermissionDenied as i32)
        );
        assert!(!read.load(Ordering::SeqCst), "the body must not be read");
    }

    #[tokio::test]
    async fn an_ingest_token_is_admitted() {
        let mut h = harness(Some(auth_table()), OtlpLimits::default(), 8);
        let (req, read) = request(
            Some("ship-secret"),
            frame(&records(2).encode_to_vec(), true),
            true,
        );
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(grpc_status(&response), None, "no error in the headers");
        assert!(read.load(Ordering::SeqCst));
        assert!(h.events.recv().await.unwrap().payload.contains("event-0"));
        assert!(h.events.recv().await.unwrap().payload.contains("event-1"));
        assert_eq!(h.metrics.otlp_log_records.get(), 2);
    }

    #[tokio::test]
    async fn the_server_is_open_without_an_auth_table() {
        let mut h = harness(None, OtlpLimits::default(), 8);
        let (req, _) = request(None, frame(&records(1).encode_to_vec(), false), false);
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(grpc_status(&response), None);
        assert!(h.events.recv().await.is_some());
    }

    #[tokio::test]
    async fn too_many_records_are_refused_before_decoding() {
        let limits = OtlpLimits {
            max_records: 3,
            ..OtlpLimits::default()
        };
        let h = harness(None, limits, 8);
        let (req, _) = request(None, frame(&records(4).encode_to_vec(), false), false);
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::ResourceExhausted as i32)
        );
        assert_eq!(
            h.metrics
                .otlp_errors
                .with_label_values(&["grpc", "too_many_records"])
                .get(),
            1
        );
        assert_eq!(
            h.metrics
                .otlp_errors
                .with_label_values(&["grpc", "decode"])
                .get(),
            0
        );
    }

    #[tokio::test]
    async fn an_over_size_message_is_refused() {
        let h = harness(None, OtlpLimits::default(), 8);
        let (req, _) = request(None, frame(&vec![0u8; MAX_DECODED_BYTES + 1], true), true);
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::ResourceExhausted as i32)
        );
    }

    #[tokio::test]
    async fn rejected_records_are_reported_as_a_partial_success() {
        let mut request = records(3);
        request.resource_logs[0].scope_logs[0].log_records[1].attributes = vec![KeyValue {
            key: "blob".into(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue("x".repeat(2 * 1024 * 1024))),
            }),
            ..Default::default()
        }];
        let (event_tx, mut events) = mpsc::channel(8);
        let metrics = Arc::new(Metrics::new());
        let service = OtlpLogsGrpcService {
            event_tx,
            metrics: metrics.clone(),
            limits: OtlpLimits::default(),
            tenancy: false,
        };
        let response = service
            .export(tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        let partial = response.partial_success.expect("a partial success");
        assert_eq!(partial.rejected_log_records, 1);
        assert!(
            partial.error_message.contains("1048576"),
            "{}",
            partial.error_message
        );
        assert!(events.recv().await.is_some());
        assert!(events.recv().await.is_some());
        assert_eq!(
            metrics
                .otlp_rejected_log_records
                .with_label_values(&["grpc", "too_large"])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn an_export_into_a_full_channel_counts_back_pressure() {
        let h = harness(None, OtlpLimits::default(), 1);
        let Harness {
            server,
            mut events,
            metrics,
        } = h;
        let (req, _) = request(None, frame(&records(3).encode_to_vec(), false), false);
        let export = tokio::spawn(server.oneshot(req));
        for _ in 0..3 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            events.recv().await.expect("event");
        }
        let response = export.await.unwrap().unwrap();
        assert_eq!(grpc_status(&response), None);
        assert!(metrics.back_pressure_events.get() >= 1);
    }

    /// A request that sends half its body and then stalls.
    fn trickling(message: &[u8]) -> http::Request<Body> {
        let mut first = Some(bytes::Bytes::copy_from_slice(&message[..message.len() / 2]));
        let stream = futures::stream::poll_fn(move |_| match first.take() {
            Some(chunk) => Poll::Ready(Some(Ok::<_, std::io::Error>(chunk))),
            None => Poll::Pending,
        });
        http::Request::builder()
            .method("POST")
            .uri(format!("http://localhost{EXPORT_PATH}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Body::from_stream(stream))
            .unwrap()
    }

    #[tokio::test]
    async fn trickling_requests_hold_no_slot() {
        let h = harness(None, OtlpLimits::default(), 64);
        let message = frame(&records(1).encode_to_vec(), false);
        let stalled: Vec<_> = (0..MAX_CONCURRENT_REQUESTS)
            .map(|_| tokio::spawn(h.server.clone().oneshot(trickling(&message))))
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (req, _) = request(None, message.clone(), false);
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            h.server.clone().oneshot(req),
        )
        .await
        .expect("a complete request is served while others trickle")
        .unwrap();
        assert_eq!(grpc_status(&response), None);
        for task in stalled {
            assert!(!task.is_finished());
            task.abort();
        }
    }

    fn server_with_permits(
        permits: Arc<Semaphore>,
    ) -> (OtlpGrpcServer, Arc<Metrics>, mpsc::Receiver<RawEvent>) {
        server_with_budgets(permits, Arc::new(Semaphore::new(MAX_RECEIVING_BYTES)))
    }

    fn server_with_budgets(
        permits: Arc<Semaphore>,
        receiving: Arc<Semaphore>,
    ) -> (OtlpGrpcServer, Arc<Metrics>, mpsc::Receiver<RawEvent>) {
        let (event_tx, events) = mpsc::channel(8);
        let metrics = Arc::new(Metrics::new());
        let server = OtlpGrpcServer::new(
            OtlpLogsGrpcService {
                event_tx,
                metrics: metrics.clone(),
                limits: OtlpLimits::default(),
                tenancy: false,
            },
            None,
            permits,
            receiving,
        );
        (server, metrics, events)
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_past_the_receive_budget_is_unavailable() {
        let receiving = Arc::new(Semaphore::new(64));
        let (server, metrics, _events) = server_with_budgets(
            Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            receiving.clone(),
        );
        let (req, _) = request(None, frame(&records(20).encode_to_vec(), false), false);
        let response = server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::Unavailable as i32)
        );
        assert_eq!(
            metrics
                .otlp_errors
                .with_label_values(&["grpc", "busy"])
                .get(),
            1
        );
        assert_eq!(receiving.available_permits(), 64, "the budget is released");
    }

    #[tokio::test]
    async fn a_body_within_the_receive_budget_is_released_after_decoding() {
        let receiving = Arc::new(Semaphore::new(1024 * 1024));
        let (server, _, mut events) = server_with_budgets(
            Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            receiving.clone(),
        );
        let (req, _) = request(None, frame(&records(3).encode_to_vec(), false), false);
        let response = server.oneshot(req).await.unwrap();
        assert_eq!(grpc_status(&response), None);
        assert!(events.recv().await.is_some());
        assert_eq!(receiving.available_permits(), 1024 * 1024);
    }

    fn http_body(chunks: Vec<&[u8]>) -> axum::body::Body {
        let chunks: Vec<bytes::Bytes> = chunks
            .into_iter()
            .map(bytes::Bytes::copy_from_slice)
            .collect();
        let stream = futures::stream::iter(chunks.into_iter().map(Ok::<_, std::io::Error>));
        axum::body::Body::from_stream(stream)
    }

    #[tokio::test(start_paused = true)]
    async fn http_bodies_are_charged_to_the_receive_budget() {
        let budget = Arc::new(Semaphore::new(8));
        let (body, held) = read_body(http_body(vec![b"abc", b"def"]), None, &budget)
            .await
            .unwrap();
        assert_eq!(&body[..], b"abcdef");
        assert_eq!(budget.available_permits(), 2);
        let refused = read_body(http_body(vec![b"abc"]), None, &budget).await;
        assert!(matches!(refused, Err(BodyRefusal::Busy)), "{refused:?}");
        drop(held);
        assert_eq!(budget.available_permits(), 8);
        assert!(
            read_body(http_body(vec![b"abc"]), None, &budget)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_http_body_over_the_size_limit_is_refused() {
        let budget = Arc::new(Semaphore::new(MAX_RECEIVING_BYTES));
        let refused = read_body(
            http_body(vec![b"x"]),
            Some(MAX_HTTP_BODY_BYTES as u64 + 1),
            &budget,
        )
        .await;
        assert!(matches!(refused, Err(BodyRefusal::TooLarge)));
        let big = vec![0u8; MAX_HTTP_BODY_BYTES + 1];
        let refused = read_body(http_body(vec![&big]), None, &budget).await;
        assert!(matches!(refused, Err(BodyRefusal::TooLarge)));
        assert_eq!(budget.available_permits(), MAX_RECEIVING_BYTES);
    }

    #[tokio::test]
    async fn a_decoded_request_waits_for_a_slot() {
        let permits = Arc::new(Semaphore::new(1));
        let (server, _, _events) = server_with_permits(permits.clone());
        let held = permits.clone().acquire_owned().await.unwrap();
        let (req, read) = request(None, frame(&records(1).encode_to_vec(), false), false);
        let pending = tokio::spawn(server.oneshot(req));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!pending.is_finished());
        assert!(
            read.load(Ordering::SeqCst),
            "the body is read before the slot"
        );
        drop(held);
        let response = pending.await.unwrap().unwrap();
        assert_eq!(grpc_status(&response), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_refused_a_slot_is_unavailable() {
        let permits = Arc::new(Semaphore::new(1));
        let (server, metrics, _events) = server_with_permits(permits.clone());
        let _held = permits.clone().acquire_owned().await.unwrap();
        let (req, _) = request(None, frame(&records(1).encode_to_vec(), false), false);
        let response = server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::Unavailable as i32)
        );
        assert_eq!(
            metrics
                .otlp_errors
                .with_label_values(&["grpc", "busy"])
                .get(),
            1
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn forwarding_a_large_request_yields_to_other_tasks() {
        let request = records(10_000);
        let (tx, mut rx) = mpsc::channel(20_000);
        let metrics = Metrics::new();
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                counter.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        let forwarded =
            forward_records(&request, None, OtlpLimits::default(), &tx, &metrics, "http")
                .await
                .ok()
                .unwrap();
        ticker.abort();
        assert_eq!(forwarded.accepted, 10_000);
        assert!(
            ticks.load(Ordering::Relaxed) >= 10_000 / YIELD_EVERY_RECORDS / 2,
            "other tasks ran {} times",
            ticks.load(Ordering::Relaxed)
        );
        assert!(rx.recv().await.is_some());
    }
}
