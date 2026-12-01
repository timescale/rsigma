//! OTLP log intake shared by `POST /v1/logs` and the gRPC `LogsService`.
//!
//! Both transports read and decode a request before it takes one of the
//! [`MAX_CONCURRENT_REQUESTS`] shared slots, so a client that sends its body
//! slowly holds none; a request that waits longer than [`SLOT_WAIT`] for a
//! slot is refused as busy. While a body is received, its bytes count against
//! a shared [`MAX_RECEIVING_BYTES`] budget, of which one peer may hold at
//! most [`MAX_RECEIVING_BYTES_PER_PEER`], and a body that takes longer than
//! [`MAX_RECEIVE_TIME`] to arrive is refused. Once a body has arrived, it
//! waits for one of the [`MAX_CONCURRENT_DECODES`] decode slots and for
//! [`MAX_DECODED_BYTES`] of the shared [`MAX_DECODED_IN_FLIGHT`] budget,
//! which it holds until its records are forwarded. They refuse a request with
//! more log records than the configured limit, or more than
//! [`MAX_ELEMENTS_PER_REQUEST`] repeated elements, before it is decoded (and
//! again after, from the decoded request), and flatten records within
//! [`OtlpLimits`], yielding to other tasks as they go and reporting the
//! records they reject as an OTLP partial success. The gRPC server checks the
//! bearer token and tenancy from the request headers before it reads the
//! body.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http;
use prost::Message;
use rsigma_eval::TenantId;
use rsigma_runtime::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
    LogRecordConverter, MetricsHook, OtlpLimits, RawEvent, RejectedRecords, count_request,
    element_count, log_record_count,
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

/// How long a request waits for room in a budget or for a slot before it is
/// refused as busy (HTTP 503 with `Retry-After`, gRPC `UNAVAILABLE`), both of
/// which OTLP exporters retry.
pub(crate) const SLOT_WAIT: Duration = Duration::from_secs(2);

/// Bytes of OTLP request bodies held while they are received and decoded,
/// over both transports together. A request whose next chunk would pass it
/// waits up to [`SLOT_WAIT`] for room, then is refused as busy.
pub(crate) const MAX_RECEIVING_BYTES: usize = 64 * 1024 * 1024;

/// Bytes of [`MAX_RECEIVING_BYTES`] the bodies of one peer may hold at once:
/// one bearer token when the request carries one, otherwise one client IP
/// address (one /64 network for IPv6). A chunk past it waits up to
/// [`SLOT_WAIT`] for the peer's own bodies to free room, then is refused as
/// busy.
pub(crate) const MAX_RECEIVING_BYTES_PER_PEER: usize = MAX_RECEIVING_BYTES / 4;

/// Longest time a request body may take to arrive, however steadily it
/// trickles in. A slower body is refused (HTTP 408, gRPC
/// `DEADLINE_EXCEEDED`) and the budget it holds is released.
pub(crate) const MAX_RECEIVE_TIME: Duration = Duration::from_secs(30);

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

/// Bytes of decompressed and decoded OTLP requests held at once, over both
/// transports. Each request charges [`MAX_DECODED_BYTES`] from before it is
/// decompressed until its records are forwarded.
pub(crate) const MAX_DECODED_IN_FLIGHT: usize = 64 * 1024 * 1024;

/// OTLP requests being decompressed and decoded at once, over both
/// transports.
pub(crate) const MAX_CONCURRENT_DECODES: usize = 4;

/// Most repeated elements (resources, scopes, records, attributes, entity
/// references and their keys, and array and key-value list items at any
/// depth) one OTLP request may carry. Each decodes into its own allocation
/// however few bytes encode it, so this bounds what decoding a request costs
/// beyond its size. A request with more is refused (HTTP 413, gRPC
/// `RESOURCE_EXHAUSTED`).
pub(crate) const MAX_ELEMENTS_PER_REQUEST: usize = 200_000;

/// The gRPC method this server answers.
const EXPORT_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

/// The budgets and slots both OTLP transports share.
#[derive(Clone)]
pub(crate) struct OtlpBudgets {
    /// Requests converted and forwarded at once.
    pub permits: Arc<Semaphore>,
    /// Bytes of bodies being received and decoded.
    receiving: Arc<Semaphore>,
    /// Each peer's share of `receiving`.
    peers: Arc<PeerShares>,
    /// Requests being decompressed and decoded.
    decoding: Arc<Semaphore>,
    /// Bytes of decompressed and decoded requests held.
    decoded: Arc<Semaphore>,
    #[cfg(test)]
    probe: Arc<DecodeProbe>,
}

impl OtlpBudgets {
    /// The daemon's budgets.
    pub(crate) fn new() -> Self {
        Self::with_limits(
            MAX_CONCURRENT_REQUESTS,
            MAX_RECEIVING_BYTES,
            MAX_RECEIVING_BYTES_PER_PEER,
            MAX_CONCURRENT_DECODES,
            MAX_DECODED_IN_FLIGHT,
        )
    }

    fn with_limits(
        requests: usize,
        receiving: usize,
        per_peer: usize,
        decodes: usize,
        decoded: usize,
    ) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(requests)),
            receiving: Arc::new(Semaphore::new(receiving)),
            peers: Arc::new(PeerShares {
                share: per_peer,
                peers: Mutex::new(HashMap::new()),
            }),
            decoding: Arc::new(Semaphore::new(decodes)),
            decoded: Arc::new(Semaphore::new(decoded)),
            #[cfg(test)]
            probe: Arc::default(),
        }
    }

    /// A receive budget for one body from `peer`, holding nothing yet.
    pub(crate) fn receive(&self, peer: PeerKey) -> ReceiveHold {
        ReceiveHold {
            global: None,
            peer: None,
            share: self.peers.share(peer),
        }
    }

    /// A decode slot and the decoded bytes of one request, taken without
    /// waiting.
    fn try_decode(&self) -> Option<DecodePermits> {
        let decoding = self.decoding.clone().try_acquire_owned().ok()?;
        let decoded = self
            .decoded
            .clone()
            .try_acquire_many_owned(MAX_DECODED_BYTES as u32)
            .ok()?;
        Some(DecodePermits {
            decoding: Some(decoding),
            _decoded: decoded,
        })
    }

    /// A decode slot and the decoded bytes of one request, waiting at most
    /// [`SLOT_WAIT`] for each. `None` when either stayed taken.
    pub(crate) async fn acquire_decode(&self) -> Option<DecodePermits> {
        let decoding = tokio::time::timeout(SLOT_WAIT, self.decoding.clone().acquire_owned())
            .await
            .ok()?
            .ok()?;
        let decoded = tokio::time::timeout(
            SLOT_WAIT,
            self.decoded
                .clone()
                .acquire_many_owned(MAX_DECODED_BYTES as u32),
        )
        .await
        .ok()?
        .ok()?;
        Some(DecodePermits {
            decoding: Some(decoding),
            _decoded: decoded,
        })
    }

    /// Run one decode.
    #[cfg(not(test))]
    pub(crate) fn decode<T>(&self, decode: impl FnOnce() -> T) -> T {
        decode()
    }

    /// Run one decode, recording how many run at once.
    #[cfg(test)]
    pub(crate) fn decode<T>(&self, decode: impl FnOnce() -> T) -> T {
        self.probe.run(decode)
    }

    /// Make every decode take at least `ms` milliseconds.
    #[cfg(test)]
    pub(crate) fn stretch_decodes(&self, ms: u64) {
        self.probe
            .delay_ms
            .store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    /// The most decodes that ran at once.
    #[cfg(test)]
    pub(crate) fn peak_decodes(&self) -> usize {
        self.probe.peak.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Counts the decodes running at once, and stretches each, in tests.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct DecodeProbe {
    active: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
    delay_ms: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl DecodeProbe {
    fn run<T>(&self, decode: impl FnOnce() -> T) -> T {
        use std::sync::atomic::Ordering::SeqCst;
        let active = self.active.fetch_add(1, SeqCst) + 1;
        self.peak.fetch_max(active, SeqCst);
        std::thread::sleep(Duration::from_millis(self.delay_ms.load(SeqCst)));
        let decoded = decode();
        self.active.fetch_sub(1, SeqCst);
        decoded
    }
}

/// A decode slot and the decoded bytes of one request.
pub(crate) struct DecodePermits {
    decoding: Option<OwnedSemaphorePermit>,
    _decoded: OwnedSemaphorePermit,
}

impl DecodePermits {
    /// Give back the decode slot once the request is decoded, keeping its
    /// decoded bytes until it is forwarded.
    pub(crate) fn decoded(&mut self) {
        self.decoding = None;
    }
}

/// Who a request's body is charged to within [`MAX_RECEIVING_BYTES_PER_PEER`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum PeerKey {
    /// A named bearer token.
    Token(String),
    /// A client address: the IPv4 address, or the /64 network of an IPv6
    /// address.
    Addr(IpAddr),
    /// A request with neither, such as one over a Unix socket.
    Local,
}

/// The peer a request is charged to: its named token, else its client
/// address.
pub(crate) fn peer_key(identity: Option<&AuthIdentity>, addr: Option<SocketAddr>) -> PeerKey {
    if let Some(token) = identity.and_then(|identity| identity.token.as_ref()) {
        return PeerKey::Token(token.clone());
    }
    match addr.map(|addr| addr.ip().to_canonical()) {
        Some(IpAddr::V6(ip)) => {
            let network = u128::from(ip) & !((1u128 << 64) - 1);
            PeerKey::Addr(IpAddr::V6(network.into()))
        }
        Some(ip) => PeerKey::Addr(ip),
        None => PeerKey::Local,
    }
}

/// One semaphore of [`MAX_RECEIVING_BYTES_PER_PEER`] permits for each peer
/// with a body in flight, created on first use and dropped with its last
/// body.
struct PeerShares {
    share: usize,
    peers: Mutex<HashMap<PeerKey, Arc<Semaphore>>>,
}

impl PeerShares {
    fn share(self: &Arc<Self>, key: PeerKey) -> PeerShare {
        let semaphore = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(self.share)))
            .clone();
        PeerShare {
            shares: self.clone(),
            key,
            semaphore,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.peers.lock().unwrap().len()
    }
}

/// One body's use of its peer's share. Dropping the last one for a peer
/// removes the peer's semaphore.
struct PeerShare {
    shares: Arc<PeerShares>,
    key: PeerKey,
    semaphore: Arc<Semaphore>,
}

impl Drop for PeerShare {
    fn drop(&mut self) {
        let mut peers = self.shares.peers.lock().unwrap_or_else(|e| e.into_inner());
        // The map's reference and this one: no other body and no permit of
        // this peer is left.
        if Arc::strong_count(&self.semaphore) == 2 {
            peers.remove(&self.key);
        }
    }
}

/// The receive budget one body holds: its bytes in the shared budget and in
/// its peer's share, released when it is dropped.
pub(crate) struct ReceiveHold {
    global: Option<OwnedSemaphorePermit>,
    peer: Option<OwnedSemaphorePermit>,
    // Dropped after the permits, which hold a reference to its semaphore.
    share: PeerShare,
}

/// Bytes charged to a peer's share and to the shared budget.
struct ReceivePermits {
    peer: OwnedSemaphorePermit,
    global: OwnedSemaphorePermit,
}

impl ReceiveHold {
    fn keep(&mut self, permits: ReceivePermits) {
        merge(&mut self.peer, permits.peer);
        merge(&mut self.global, permits.global);
    }

    /// Give back every byte held, keeping the peer's share until the body
    /// is dropped.
    fn release(&mut self) {
        self.global = None;
        self.peer = None;
    }

    /// Charge `bytes` to the peer's share and then to the shared budget,
    /// without waiting.
    fn try_charge(&self, bytes: u32, budgets: &OtlpBudgets) -> Option<ReceivePermits> {
        let peer = self
            .share
            .semaphore
            .clone()
            .try_acquire_many_owned(bytes)
            .ok()?;
        let global = budgets
            .receiving
            .clone()
            .try_acquire_many_owned(bytes)
            .ok()?;
        Some(ReceivePermits { peer, global })
    }

    /// Charge `bytes` to the peer's share and then to the shared budget,
    /// waiting at most [`SLOT_WAIT`] for each.
    fn charge(
        &self,
        bytes: u32,
        budgets: &OtlpBudgets,
    ) -> impl std::future::Future<Output = Option<ReceivePermits>> + Send + 'static {
        let peer = self.share.semaphore.clone();
        let global = budgets.receiving.clone();
        async move {
            let peer = take_budget(&peer, bytes).await?;
            let global = take_budget(&global, bytes).await?;
            Some(ReceivePermits { peer, global })
        }
    }
}

fn merge(held: &mut Option<OwnedSemaphorePermit>, permit: OwnedSemaphorePermit) {
    match held.as_mut() {
        Some(held) => held.merge(permit),
        None => *held = Some(permit),
    }
}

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

/// The message of a request refused for carrying more than
/// [`MAX_ELEMENTS_PER_REQUEST`] repeated elements.
pub(crate) fn too_many_elements_message(elements: usize) -> String {
    format!(
        "request carries {elements} repeated elements, more than the limit of \
         {MAX_ELEMENTS_PER_REQUEST}"
    )
}

/// The message of a body refused for taking longer than [`MAX_RECEIVE_TIME`].
pub(crate) fn receive_timeout_message() -> String {
    format!(
        "request body took longer than {}s to arrive",
        MAX_RECEIVE_TIME.as_secs()
    )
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
    /// The receive budget or the peer's share stayed full for [`SLOT_WAIT`].
    Busy,
    /// The body took longer than [`MAX_RECEIVE_TIME`] to arrive.
    Timeout,
    /// The client failed or stalled while sending it.
    Read(String),
}

/// Take `bytes` of a budget, waiting at most [`SLOT_WAIT`].
async fn take_budget(budget: &Arc<Semaphore>, bytes: u32) -> Option<OwnedSemaphorePermit> {
    if let Ok(permit) = budget.clone().try_acquire_many_owned(bytes) {
        return Some(permit);
    }
    tokio::time::timeout(SLOT_WAIT, budget.clone().acquire_many_owned(bytes))
        .await
        .ok()?
        .ok()
}

/// Read an OTLP/HTTP body from `peer`, charging every chunk to its peer's
/// share and to the shared receive budget as it arrives, within
/// [`MAX_RECEIVE_TIME`]. Returns the body with the budget it holds, which the
/// caller releases once the body is decoded.
pub(crate) async fn read_body(
    body: axum::body::Body,
    content_length: Option<u64>,
    budgets: &OtlpBudgets,
    peer: PeerKey,
) -> Result<(prost::bytes::Bytes, ReceiveHold), BodyRefusal> {
    use futures_util::StreamExt;

    if content_length.is_some_and(|len| len > MAX_HTTP_BODY_BYTES as u64) {
        return Err(BodyRefusal::TooLarge);
    }
    let mut hold = budgets.receive(peer);
    let mut buf = prost::bytes::BytesMut::new();
    let mut chunks = body.into_data_stream();
    let receive = async {
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|e| BodyRefusal::Read(e.to_string()))?;
            if buf.len() + chunk.len() > MAX_HTTP_BODY_BYTES {
                return Err(BodyRefusal::TooLarge);
            }
            if !chunk.is_empty() {
                let bytes = u32::try_from(chunk.len()).map_err(|_| BodyRefusal::TooLarge)?;
                let permits = hold.charge(bytes, budgets).await.ok_or(BodyRefusal::Busy)?;
                hold.keep(permits);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(())
    };
    match tokio::time::timeout(MAX_RECEIVE_TIME, receive).await {
        Ok(received) => received?,
        Err(_) => return Err(BodyRefusal::Timeout),
    }
    Ok((buf.freeze(), hold))
}

/// How far a gRPC request body has delivered its one length-prefixed
/// message.
#[derive(Default)]
struct MessageProgress {
    /// The 5-byte prefix: a compression flag and the message length.
    prefix: [u8; 5],
    prefix_len: usize,
    received: usize,
    complete: bool,
}

impl MessageProgress {
    /// Count a data frame, returning whether it completes the message.
    fn advance(&mut self, data: &impl prost::bytes::Buf) -> bool {
        if self.complete {
            return false;
        }
        if self.prefix_len < self.prefix.len() {
            let mut slices = [std::io::IoSlice::new(&[]); 5];
            let filled = data.chunks_vectored(&mut slices);
            for byte in slices[..filled].iter().flat_map(|slice| slice.iter()) {
                if self.prefix_len == self.prefix.len() {
                    break;
                }
                self.prefix[self.prefix_len] = *byte;
                self.prefix_len += 1;
            }
        }
        self.received = self.received.saturating_add(data.remaining());
        if self.prefix_len < self.prefix.len() {
            return false;
        }
        let len = u32::from_be_bytes([
            self.prefix[1],
            self.prefix[2],
            self.prefix[3],
            self.prefix[4],
        ]);
        self.complete = self.received >= self.prefix.len().saturating_add(len as usize);
        self.complete
    }
}

/// A gRPC request body that charges every data frame to its peer's share
/// and to the shared receive budget as it arrives, and takes a decode slot
/// and the decoded bytes of the request before it hands over the frame that
/// completes the message, so the message is neither decompressed nor decoded
/// outside the decode budgets. It fails the request with `UNAVAILABLE` when a
/// budget stays full for [`SLOT_WAIT`], and with `DEADLINE_EXCEEDED` once the
/// body has taken [`MAX_RECEIVE_TIME`]. The receive budget is released when
/// the body is dropped, once the message is decoded; the decode permits pass
/// to the `Export` call through `decode`.
struct BudgetedBody<B: hyper::body::Body> {
    inner: B,
    // Dropped before `hold`: a pending charge holds its peer's semaphore.
    waiting: Option<(hyper::body::Frame<B::Data>, Pending)>,
    budgets: OtlpBudgets,
    metrics: Arc<Metrics>,
    hold: ReceiveHold,
    message: MessageProgress,
    decode: DecodeSlot,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

/// The decode permits a gRPC body took, for its `Export` call.
type DecodeSlot = Arc<Mutex<Option<DecodePermits>>>;

/// A budget a data frame waits for before it is handed over.
enum Pending {
    /// Its bytes, and then the decode permits when it completes the message.
    Receive(
        Pin<Box<dyn std::future::Future<Output = Option<ReceivePermits>> + Send>>,
        bool,
    ),
    /// The decode permits for the message it completes.
    Decode(Pin<Box<dyn std::future::Future<Output = Option<DecodePermits>> + Send>>),
}

impl<B: hyper::body::Body> BudgetedBody<B> {
    fn new(
        inner: B,
        budgets: OtlpBudgets,
        metrics: Arc<Metrics>,
        hold: ReceiveHold,
        decode: DecodeSlot,
    ) -> Self {
        Self {
            inner,
            waiting: None,
            budgets,
            metrics,
            hold,
            message: MessageProgress::default(),
            decode,
            deadline: Box::pin(tokio::time::sleep(MAX_RECEIVE_TIME)),
        }
    }

    /// Take the decode permits for a completed message, or the future that
    /// waits for them.
    fn decode_permits(&mut self) -> Option<Pending> {
        match self.budgets.try_decode() {
            Some(permits) => {
                *self.decode.lock().unwrap_or_else(|e| e.into_inner()) = Some(permits);
                None
            }
            None => {
                let budgets = self.budgets.clone();
                Some(Pending::Decode(Box::pin(async move {
                    budgets.acquire_decode().await
                })))
            }
        }
    }

    fn busy(&mut self) -> StdError {
        self.metrics
            .otlp_errors
            .with_label_values(&["grpc", "busy"])
            .inc();
        Box::new(Status::unavailable(busy_message()))
    }

    fn timed_out(&mut self) -> StdError {
        self.waiting = None;
        self.hold.release();
        self.metrics
            .otlp_errors
            .with_label_values(&["grpc", "receive_timeout"])
            .inc();
        Box::new(Status::deadline_exceeded(receive_timeout_message()))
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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use prost::bytes::Buf;

        let this = &mut *self;
        loop {
            if let Some((_, pending)) = this.waiting.as_mut() {
                let next = match pending {
                    Pending::Receive(charge, completes) => match charge.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(None) => None,
                        Poll::Ready(Some(permits)) => {
                            this.hold.keep(permits);
                            Some(*completes)
                        }
                    },
                    Pending::Decode(decode) => match decode.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(None) => None,
                        Poll::Ready(Some(permits)) => {
                            *this.decode.lock().unwrap_or_else(|e| e.into_inner()) = Some(permits);
                            Some(false)
                        }
                    },
                };
                let Some(completes) = next else {
                    this.waiting = None;
                    return Poll::Ready(Some(Err(this.busy())));
                };
                if completes && let Some(pending) = this.decode_permits() {
                    if let Some((_, waiting)) = this.waiting.as_mut() {
                        *waiting = pending;
                    }
                    continue;
                }
                let (frame, _) = this.waiting.take().expect("waiting");
                return Poll::Ready(Some(Ok(frame)));
            }
            let frame = match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => {
                    if this.deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Some(Err(this.timed_out())));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into()))),
                Poll::Ready(Some(Ok(frame))) => frame,
            };
            if this.deadline.is_elapsed() {
                return Poll::Ready(Some(Err(this.timed_out())));
            }
            let Some(data) = frame.data_ref() else {
                return Poll::Ready(Some(Ok(frame)));
            };
            let len = data.remaining();
            let completes = this.message.advance(data);
            if len > 0 {
                let Ok(bytes) = u32::try_from(len) else {
                    return Poll::Ready(Some(Err(Box::new(Status::resource_exhausted(
                        "OTLP request frame is too large",
                    )))));
                };
                match this.hold.try_charge(bytes, &this.budgets) {
                    Some(permits) => this.hold.keep(permits),
                    None => {
                        let charge = Box::pin(this.hold.charge(bytes, &this.budgets));
                        this.waiting = Some((frame, Pending::Receive(charge, completes)));
                        continue;
                    }
                }
            }
            if completes && let Some(pending) = this.decode_permits() {
                this.waiting = Some((frame, pending));
                continue;
            }
            return Poll::Ready(Some(Ok(frame)));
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
            let elements = element_count(&request);
            if elements > MAX_ELEMENTS_PER_REQUEST {
                self.metrics
                    .otlp_errors
                    .with_label_values(&["grpc", "too_many_elements"])
                    .inc();
                return Err(Status::resource_exhausted(too_many_elements_message(
                    elements,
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
/// [`OtlpLimits::max_records`] or more than [`MAX_ELEMENTS_PER_REQUEST`]
/// elements before decoding it, decompresses and decodes it only within the
/// decode budgets, and takes one of the shared request slots only once the
/// message is decoded.
#[derive(Clone)]
pub(crate) struct OtlpGrpcServer {
    service: Arc<OtlpLogsGrpcService>,
    auth: Option<Arc<ApiAuth>>,
    budgets: OtlpBudgets,
}

impl OtlpGrpcServer {
    pub(crate) fn new(
        service: OtlpLogsGrpcService,
        auth: Option<ApiAuth>,
        budgets: OtlpBudgets,
    ) -> Self {
        Self {
            service: Arc::new(service),
            auth: auth.map(Arc::new),
            budgets,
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
        let peer = peer_key(
            request.extensions().get::<AuthIdentity>(),
            request
                .extensions()
                .get::<axum::extract::ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        );
        let service = self.service.clone();
        let budgets = self.budgets.clone();
        let decode = DecodeSlot::default();
        let hold = budgets.receive(peer);
        let request = request.map(|body| {
            BudgetedBody::new(
                body,
                budgets.clone(),
                service.metrics.clone(),
                hold,
                decode.clone(),
            )
        });
        Box::pin(async move {
            let codec = LogsCodec {
                max_records: service.limits.max_records,
                metrics: service.metrics.clone(),
                budgets: budgets.clone(),
            };
            let mut grpc = tonic::server::Grpc::new(codec)
                .accept_compressed(CompressionEncoding::Gzip)
                .send_compressed(CompressionEncoding::Gzip)
                .max_decoding_message_size(MAX_DECODED_BYTES);
            let export = Export {
                service,
                budgets,
                decode,
            };
            Ok(grpc.unary(export, request).await)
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

/// Runs one decoded `Export` call within a shared request slot, holding the
/// request's decoded bytes until its records are forwarded.
struct Export {
    service: Arc<OtlpLogsGrpcService>,
    budgets: OtlpBudgets,
    decode: DecodeSlot,
}

impl UnaryService<ExportLogsServiceRequest> for Export {
    type Response = ExportLogsServiceResponse;
    type Future = BoxFuture<tonic::Response<Self::Response>, Status>;

    fn call(&mut self, request: tonic::Request<ExportLogsServiceRequest>) -> Self::Future {
        let service = self.service.clone();
        let budgets = self.budgets.clone();
        let taken = self.decode.lock().unwrap_or_else(|e| e.into_inner()).take();
        Box::pin(async move {
            let busy = || {
                service
                    .metrics
                    .otlp_errors
                    .with_label_values(&["grpc", "busy"])
                    .inc();
                Status::unavailable(busy_message())
            };
            let mut decode = match taken {
                Some(decode) => decode,
                None => budgets.acquire_decode().await.ok_or_else(busy)?,
            };
            decode.decoded();
            let Some(_slot) = acquire_slot(&budgets.permits).await else {
                return Err(busy());
            };
            let exported = service.export(request).await;
            drop(decode);
            exported
        })
    }
}

/// Protobuf codec for `Export` that counts a message's log records before
/// decoding it.
struct LogsCodec {
    max_records: usize,
    metrics: Arc<Metrics>,
    budgets: OtlpBudgets,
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
            budgets: self.budgets.clone(),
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
    budgets: OtlpBudgets,
}

impl RequestDecoder {
    fn decode_bytes(&self, bytes: &[u8]) -> Result<ExportLogsServiceRequest, Status> {
        let refuse = |reason: &str, status: Status| {
            self.metrics
                .otlp_errors
                .with_label_values(&["grpc", reason])
                .inc();
            Err(status)
        };
        if let Some(counts) = count_request(bytes) {
            if counts.records > self.max_records {
                return refuse(
                    "too_many_records",
                    Status::resource_exhausted(too_many_records_message(
                        counts.records,
                        self.max_records,
                    )),
                );
            }
            if counts.elements > MAX_ELEMENTS_PER_REQUEST {
                return refuse(
                    "too_many_elements",
                    Status::resource_exhausted(too_many_elements_message(counts.elements)),
                );
            }
        }
        self.budgets
            .decode(|| ExportLogsServiceRequest::decode(bytes))
            .or_else(|e| refuse("decode", Status::internal(e.to_string())))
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
            OtlpBudgets::new(),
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

    /// Budgets with the given request slots, receive budget, and per-peer
    /// share, and the daemon's decode budgets.
    fn budgets(requests: usize, receiving: usize, per_peer: usize) -> OtlpBudgets {
        OtlpBudgets::with_limits(
            requests,
            receiving,
            per_peer,
            MAX_CONCURRENT_DECODES,
            MAX_DECODED_IN_FLIGHT,
        )
    }

    fn server_with_budgets(
        budgets: OtlpBudgets,
    ) -> (OtlpGrpcServer, Arc<Metrics>, mpsc::Receiver<RawEvent>) {
        let (event_tx, events) = mpsc::channel(64);
        let metrics = Arc::new(Metrics::new());
        let server = OtlpGrpcServer::new(
            OtlpLogsGrpcService {
                event_tx,
                metrics: metrics.clone(),
                limits: OtlpLimits::default(),
                tenancy: false,
            },
            None,
            budgets,
        );
        (server, metrics, events)
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_past_the_receive_budget_is_unavailable() {
        let budgets = budgets(MAX_CONCURRENT_REQUESTS, 64, 64);
        let (server, metrics, _events) = server_with_budgets(budgets.clone());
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
        assert_eq!(
            budgets.receiving.available_permits(),
            64,
            "the budget is released"
        );
        assert_eq!(budgets.peers.len(), 0, "the peer's share is dropped");
    }

    #[tokio::test]
    async fn a_body_within_the_receive_budget_is_released_after_decoding() {
        let budgets = budgets(MAX_CONCURRENT_REQUESTS, 1024 * 1024, 1024 * 1024);
        let (server, _, mut events) = server_with_budgets(budgets.clone());
        let (req, _) = request(None, frame(&records(3).encode_to_vec(), false), false);
        let response = server.oneshot(req).await.unwrap();
        assert_eq!(grpc_status(&response), None);
        assert!(events.recv().await.is_some());
        assert_eq!(budgets.receiving.available_permits(), 1024 * 1024);
        assert_eq!(budgets.decoded.available_permits(), MAX_DECODED_IN_FLIGHT);
        assert_eq!(budgets.decoding.available_permits(), MAX_CONCURRENT_DECODES);
        assert_eq!(budgets.peers.len(), 0);
    }

    fn http_body(chunks: Vec<&[u8]>) -> axum::body::Body {
        let chunks: Vec<bytes::Bytes> = chunks
            .into_iter()
            .map(bytes::Bytes::copy_from_slice)
            .collect();
        let stream = futures::stream::iter(chunks.into_iter().map(Ok::<_, std::io::Error>));
        axum::body::Body::from_stream(stream)
    }

    /// An HTTP body that sends `first` and then stalls.
    fn stalled_http_body(first: &[u8]) -> axum::body::Body {
        let mut first = Some(bytes::Bytes::copy_from_slice(first));
        axum::body::Body::from_stream(futures::stream::poll_fn(move |_| match first.take() {
            Some(chunk) => Poll::Ready(Some(Ok::<_, std::io::Error>(chunk))),
            None => Poll::Pending,
        }))
    }

    fn addr(ip: &str) -> PeerKey {
        peer_key(None, Some(SocketAddr::new(ip.parse().unwrap(), 4318)))
    }

    #[tokio::test(start_paused = true)]
    async fn http_bodies_are_charged_to_the_receive_budget() {
        let budgets = budgets(MAX_CONCURRENT_REQUESTS, 8, 8);
        let (body, held) = read_body(
            http_body(vec![b"abc", b"def"]),
            None,
            &budgets,
            PeerKey::Local,
        )
        .await
        .unwrap();
        assert_eq!(&body[..], b"abcdef");
        assert_eq!(budgets.receiving.available_permits(), 2);
        let refused = read_body(http_body(vec![b"abc"]), None, &budgets, PeerKey::Local).await;
        assert!(matches!(refused, Err(BodyRefusal::Busy)));
        drop(held);
        assert_eq!(budgets.receiving.available_permits(), 8);
        assert_eq!(budgets.peers.len(), 0);
        assert!(
            read_body(http_body(vec![b"abc"]), None, &budgets, PeerKey::Local)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_http_body_over_the_size_limit_is_refused() {
        let budgets = OtlpBudgets::new();
        let refused = read_body(
            http_body(vec![b"x"]),
            Some(MAX_HTTP_BODY_BYTES as u64 + 1),
            &budgets,
            PeerKey::Local,
        )
        .await;
        assert!(matches!(refused, Err(BodyRefusal::TooLarge)));
        let big = vec![0u8; MAX_HTTP_BODY_BYTES + 1];
        let refused = read_body(http_body(vec![&big]), None, &budgets, PeerKey::Local).await;
        assert!(matches!(refused, Err(BodyRefusal::TooLarge)));
        assert_eq!(budgets.receiving.available_permits(), MAX_RECEIVING_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn trickled_http_body_times_out_and_returns_permits() {
        let budgets = OtlpBudgets::new();
        let reading = {
            let budgets = budgets.clone();
            tokio::spawn(async move {
                read_body(
                    stalled_http_body(b"partial"),
                    None,
                    &budgets,
                    addr("192.0.2.1"),
                )
                .await
            })
        };
        tokio::time::advance(MAX_RECEIVE_TIME - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!reading.is_finished(), "the body still has time to arrive");
        assert_eq!(
            budgets.receiving.available_permits(),
            MAX_RECEIVING_BYTES - b"partial".len()
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        let refused = reading.await.unwrap();
        assert!(matches!(refused, Err(BodyRefusal::Timeout)));
        assert_eq!(budgets.receiving.available_permits(), MAX_RECEIVING_BYTES);
        assert_eq!(budgets.peers.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn trickled_grpc_body_times_out() {
        let budgets = OtlpBudgets::new();
        let (server, metrics, _events) = server_with_budgets(budgets.clone());
        let message = frame(&records(1).encode_to_vec(), false);
        let started = tokio::time::Instant::now();
        let response = server.oneshot(trickling(&message)).await.unwrap();
        assert!(started.elapsed() >= MAX_RECEIVE_TIME);
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::DeadlineExceeded as i32)
        );
        assert_eq!(
            metrics
                .otlp_errors
                .with_label_values(&["grpc", "receive_timeout"])
                .get(),
            1
        );
        assert_eq!(budgets.receiving.available_permits(), MAX_RECEIVING_BYTES);
        assert_eq!(budgets.peers.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn second_peer_admitted_while_first_holds_its_share() {
        let budgets = budgets(MAX_CONCURRENT_REQUESTS, 64, 16);
        let first = {
            let budgets = budgets.clone();
            tokio::spawn(async move {
                read_body(
                    stalled_http_body(&[0; 16]),
                    None,
                    &budgets,
                    addr("192.0.2.1"),
                )
                .await
            })
        };
        tokio::task::yield_now().await;
        assert_eq!(budgets.receiving.available_permits(), 48);
        let refused = read_body(http_body(vec![b"x"]), None, &budgets, addr("192.0.2.1")).await;
        assert!(
            matches!(refused, Err(BodyRefusal::Busy)),
            "the first peer's share is full"
        );
        let (body, held) = read_body(http_body(vec![&[1; 16]]), None, &budgets, addr("192.0.2.2"))
            .await
            .expect("another peer is admitted");
        assert_eq!(body.len(), 16);
        assert_eq!(budgets.peers.len(), 2);
        first.abort();
        let _ = first.await;
        drop(held);
        assert_eq!(budgets.receiving.available_permits(), 64);
        assert_eq!(budgets.peers.len(), 0);
    }

    /// `request` from the client address `ip`.
    fn from(ip: &str, mut req: http::Request<Body>) -> http::Request<Body> {
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::new(
                ip.parse().unwrap(),
                4317,
            )));
        req
    }

    #[tokio::test(start_paused = true)]
    async fn second_grpc_peer_admitted_while_first_holds_its_share() {
        let budgets = budgets(MAX_CONCURRENT_REQUESTS, 1024, 256);
        let (server, metrics, mut events) = server_with_budgets(budgets.clone());
        let mut big = records(1);
        big.resource_logs[0].scope_logs[0].log_records[0].body = Some(AnyValue {
            value: Some(any_value::Value::StringValue("x".repeat(1024))),
        });
        let held = frame(&big.encode_to_vec(), false);
        let first = tokio::spawn(
            server
                .clone()
                .oneshot(from("192.0.2.1", trickling(&held[..512]))),
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(budgets.receiving.available_permits(), 1024 - 256);
        let message = frame(&records(1).encode_to_vec(), false);
        let (req, _) = request(None, message.clone(), false);
        let response = server
            .clone()
            .oneshot(from("192.0.2.1", req))
            .await
            .unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::Unavailable as i32),
            "the first peer's share is full"
        );
        assert_eq!(
            metrics
                .otlp_errors
                .with_label_values(&["grpc", "busy"])
                .get(),
            1
        );
        let (req, _) = request(None, message, false);
        let response = server.oneshot(from("192.0.2.2", req)).await.unwrap();
        assert_eq!(grpc_status(&response), None, "another peer is admitted");
        assert!(events.recv().await.is_some());
        first.abort();
        let _ = first.await;
        assert_eq!(budgets.receiving.available_permits(), 1024);
        assert_eq!(budgets.peers.len(), 0);
    }

    #[tokio::test]
    async fn a_body_dropped_while_waiting_for_the_budget_frees_its_peer() {
        let budgets = budgets(MAX_CONCURRENT_REQUESTS, 64, 64);
        let full = budgets
            .receiving
            .clone()
            .try_acquire_many_owned(64)
            .unwrap();
        let (server, _, _events) = server_with_budgets(budgets.clone());
        let (req, read) = request(None, frame(&records(1).encode_to_vec(), false), false);
        let waiting = tokio::spawn(server.oneshot(req));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(read.load(Ordering::SeqCst));
        assert!(!waiting.is_finished(), "the body waits for the budget");
        assert_eq!(budgets.peers.len(), 1);
        waiting.abort();
        let _ = waiting.await;
        assert_eq!(budgets.peers.len(), 0, "the peer's share is dropped");
        drop(full);
        assert_eq!(budgets.receiving.available_permits(), 64);
    }

    #[test]
    fn peers_are_keyed_by_token_then_address() {
        let identity = AuthIdentity {
            token: Some("shipper".into()),
            tenant: None,
            all_tenants: false,
        };
        let client = Some(SocketAddr::new("192.0.2.1".parse().unwrap(), 1));
        assert_eq!(
            peer_key(Some(&identity), client),
            PeerKey::Token("shipper".into())
        );
        let anonymous = AuthIdentity {
            token: None,
            ..identity
        };
        assert_eq!(
            peer_key(Some(&anonymous), client),
            PeerKey::Addr("192.0.2.1".parse().unwrap())
        );
        assert_eq!(addr("2001:db8:1:2:3:4:5:6"), addr("2001:db8:1:2:ffff::1"));
        assert_eq!(
            addr("2001:db8:1:2:3:4:5:6"),
            PeerKey::Addr("2001:db8:1:2::".parse().unwrap())
        );
        assert_ne!(addr("2001:db8:1:2::1"), addr("2001:db8:1:3::1"));
        assert_eq!(addr("::ffff:192.0.2.1"), addr("192.0.2.1"));
        assert_eq!(peer_key(None, None), PeerKey::Local);
    }

    #[tokio::test]
    async fn a_decoded_request_waits_for_a_slot() {
        let budgets = budgets(1, MAX_RECEIVING_BYTES, MAX_RECEIVING_BYTES_PER_PEER);
        let (server, _, _events) = server_with_budgets(budgets.clone());
        let held = budgets.permits.clone().try_acquire_owned().unwrap();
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
        let budgets = budgets(1, MAX_RECEIVING_BYTES, MAX_RECEIVING_BYTES_PER_PEER);
        let (server, metrics, _events) = server_with_budgets(budgets.clone());
        let _held = budgets.permits.clone().try_acquire_owned().unwrap();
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
        assert_eq!(budgets.decoded.available_permits(), MAX_DECODED_IN_FLIGHT);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn decodes_are_bounded_by_decoding_semaphore() {
        let budgets = OtlpBudgets::new();
        budgets.stretch_decodes(50);
        let (server, _, mut events) = server_with_budgets(budgets.clone());
        let message = frame(&records(1).encode_to_vec(), false);
        let exports: Vec<_> = (0..10)
            .map(|_| {
                let (req, _) = request(None, message.clone(), false);
                tokio::spawn(server.clone().oneshot(req))
            })
            .collect();
        for export in exports {
            let response = export.await.unwrap().unwrap();
            assert_eq!(grpc_status(&response), None);
        }
        for _ in 0..10 {
            assert!(events.recv().await.is_some());
        }
        let peak = budgets.peak_decodes();
        assert!(
            (1..=MAX_CONCURRENT_DECODES).contains(&peak),
            "{peak} decodes ran at once"
        );
        assert_eq!(budgets.decoding.available_permits(), MAX_CONCURRENT_DECODES);
    }

    #[tokio::test(start_paused = true)]
    async fn decoded_budget_blocks_when_full() {
        let budgets = OtlpBudgets::with_limits(
            MAX_CONCURRENT_REQUESTS,
            MAX_RECEIVING_BYTES,
            MAX_RECEIVING_BYTES_PER_PEER,
            MAX_CONCURRENT_DECODES,
            MAX_DECODED_BYTES,
        );
        let held = budgets.try_decode().expect("room for one request");
        assert!(budgets.acquire_decode().await.is_none());
        assert_eq!(
            budgets.decoding.available_permits(),
            MAX_CONCURRENT_DECODES - 1,
            "a refused request gives its decode slot back"
        );
        let (server, metrics, mut events) = server_with_budgets(budgets.clone());
        let message = frame(&records(1).encode_to_vec(), true);
        let (req, _) = request(None, message.clone(), true);
        let response = server.clone().oneshot(req).await.unwrap();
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
        assert_eq!(
            budgets.peak_decodes(),
            0,
            "nothing is decoded outside the budget"
        );
        drop(held);
        let (req, _) = request(None, message, true);
        let response = server.oneshot(req).await.unwrap();
        assert_eq!(grpc_status(&response), None);
        assert!(events.recv().await.is_some());
        assert_eq!(budgets.decoded.available_permits(), MAX_DECODED_BYTES);
    }

    /// A request of `n` empty `ResourceLogs`.
    fn empty_resources(n: usize) -> ExportLogsServiceRequest {
        ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs::default(); n],
        }
    }

    #[tokio::test]
    async fn rejects_request_with_many_empty_resources() {
        let h = harness(None, OtlpLimits::default(), 8);
        let encoded = empty_resources(300_000).encode_to_vec();
        assert!(encoded.len() <= MAX_DECODED_BYTES);
        let (req, _) = request(None, frame(&encoded, false), false);
        let response = h.server.oneshot(req).await.unwrap();
        assert_eq!(
            grpc_status(&response),
            Some(tonic::Code::ResourceExhausted as i32)
        );
        assert_eq!(
            h.metrics
                .otlp_errors
                .with_label_values(&["grpc", "too_many_elements"])
                .get(),
            1
        );
        assert_eq!(
            h.metrics
                .otlp_errors
                .with_label_values(&["grpc", "decode"])
                .get(),
            0,
            "refused before it is decoded"
        );
    }

    #[tokio::test]
    async fn a_decoded_request_with_too_many_elements_is_refused() {
        let (event_tx, mut events) = mpsc::channel(8);
        let metrics = Arc::new(Metrics::new());
        let service = OtlpLogsGrpcService {
            event_tx,
            metrics: metrics.clone(),
            limits: OtlpLimits::default(),
            tenancy: false,
        };
        let refused = service
            .export(tonic::Request::new(empty_resources(
                MAX_ELEMENTS_PER_REQUEST + 1,
            )))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            metrics
                .otlp_errors
                .with_label_values(&["grpc", "too_many_elements"])
                .get(),
            1
        );
        assert!(events.try_recv().is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn single_thread_runtime_ticker_keeps_running() {
        // One resource attribute key repeated as often as the record limit
        // allows, over many records.
        let mut request = records(2_000);
        request.resource_logs[0]
            .resource
            .as_mut()
            .unwrap()
            .attributes = (0..25_000)
            .map(|i| KeyValue {
                key: "service.name".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(format!("svc-{i}"))),
                }),
                ..Default::default()
            })
            .collect();
        let (tx, mut rx) = mpsc::channel(4_000);
        let metrics = Metrics::new();
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        let started = std::time::Instant::now();
        let forwarded =
            forward_records(&request, None, OtlpLimits::default(), &tx, &metrics, "grpc")
                .await
                .ok()
                .unwrap();
        let elapsed = started.elapsed().as_millis() as usize;
        ticker.abort();
        assert_eq!(forwarded.accepted, 2_000);
        let ticks = ticks.load(Ordering::Relaxed);
        assert!(
            ticks * 10 + 100 >= elapsed,
            "the ticker ran {ticks} times in {elapsed} ms"
        );
        let event: serde_json::Value =
            serde_json::from_str(&rx.recv().await.unwrap().payload).unwrap();
        assert_eq!(event["resource.service.name"], "svc-24999");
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
