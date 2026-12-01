//! TAXII 2.1 HTTP client (OASIS TAXII 2.1).
//!
//! All wire payloads use [`TaxiiEnvelope`] — not [`crate::model::Bundle`]. Requests use
//! `Accept: application/taxii+json;version=2.1` and endpoint paths **must** end with `/`.

#![allow(clippy::result_large_err)]

mod address_filter;
mod capability;
mod client;
mod dane;
mod dns;
mod envelope;
mod error;
mod filter;
#[doc(hidden)]
pub mod fuzzing;
mod headers;
#[cfg(feature = "store")]
mod ingest;
mod media;
mod pagination;
mod policy;
mod request;
mod resources;
mod retry;
mod server_trust;
mod tls;
mod url;
mod www_authenticate;

pub mod auth;

pub use auth::{ApiKeyHeader, AuthError, BasicAuth, BearerAuth, TaxiiAuthProvider};
pub use client::{PollBudget, PollStop, PolledPage, TaxiiClient, TaxiiClientConfig};
pub use dane::TlsaRecord;
pub use dns::{
    DnsLookupOptions, TAXII2_SRV_SERVICE, resolve_taxii_srv, resolve_taxii_srv_with,
    resolve_taxii_srv_with_options, resolve_tlsa, resolve_tlsa_with, resolve_tlsa_with_options,
};
pub use envelope::{
    ManifestRecord, ManifestResponse, StatusDetail, StatusState, TaxiiEnvelope, TaxiiStatus,
    parse_envelope,
};
pub use error::TaxiiError;
pub use filter::{
    DeleteObjectFilter, ObjectByIdFilter, ObjectVersion, TaxiiFilter, VersionFilter,
    VersionSelector, VersionsQueryFilter,
};
pub use headers::{TaxiiPageHeaders, TaxiiPaged};
#[cfg(feature = "store")]
pub use ingest::{
    DEFAULT_INGEST_BUNDLE_ID, DEFAULT_MAX_OBJECTS_PER_SYNC, DEFAULT_MAX_PAGES_PER_SYNC,
    IngestError, IngestOptions, IngestReport, ingest_collection, ingest_collection_with_bundle_id,
};
#[cfg(all(feature = "store", feature = "validate"))]
pub use ingest::{IngestValidationFailure, IngestValidationReport};
pub use policy::{CapabilityPolicy, PostSubmitPolicy, PreflightPolicy};
pub use resources::{TaxiiApiRoot, TaxiiCollection, TaxiiDiscovery, VersionsResponse};
pub use retry::RetryPolicy;
pub use server_trust::{ServerTrustPolicy, SpkiPin, TlsaCache, build_rustls_config};
pub use tls::ClientCertificate;
pub use url::HttpsPolicy;
pub use www_authenticate::{AuthChallenge, parse_www_authenticate};
