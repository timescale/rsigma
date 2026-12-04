//! Poll a TAXII 2.1 collection into a dynamic-source value.
//!
//! Poll state is not persisted. After a restart the next resolve is a full poll.
//! A failed poll keeps the pages it applied and leaves the cursor unchanged. A
//! poll that stops at its budget or at `poll_timeout` keeps the pages it applied
//! and moves the cursor to just before the last page's `X-TAXII-Date-Added-Last`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rsigma_eval::pipeline::sources::{DynamicSource, SourceType, StixOptions, TaxiiAuthConfig};
use rstix::core::{StixTimestamp, TaxiiTimestamp};
use rstix::model::sdo::SdoObject;
use rstix::{
    ApiKeyHeader, BasicAuth, BearerAuth, ParseOptions, PollBudget, PollStop, StixObject,
    TaxiiClient, TaxiiClientConfig, TaxiiError, TaxiiFilter,
};

use super::stix::{IndicatorSet, StixBuild};
use super::{SourceError, SourceErrorKind};
use crate::EgressPolicy;

const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct Prepared {
    source_id: String,
    client: TaxiiClient,
    url: String,
    collection: String,
    page_size: usize,
    poll_timeout: Duration,
    /// How long building the value after a poll may take.
    parse_timeout: Duration,
    options: StixOptions,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("source_id", &self.source_id)
            .field("url", &self.url)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PollState {
    set: IndicatorSet,
    added_after: Option<TaxiiTimestamp>,
}

/// One prepared TAXII definition and its poll cursor.
pub(crate) struct TaxiiEntry {
    definition: DynamicSource,
    prepared: Prepared,
    poll: Option<PollState>,
}

/// Clients and cursors for the TAXII sources this resolver was prepared with.
///
/// Entries are keyed by source ID and by the exact definition, so a changed
/// definition can be prepared alongside the old one until it is retained.
#[derive(Default)]
pub(crate) struct TaxiiSources {
    entries: HashMap<String, Vec<TaxiiEntry>>,
}

impl TaxiiSources {
    /// Build clients for definitions that are not prepared yet.
    ///
    /// Every client is built before any entry is inserted, so an error leaves
    /// the prepared set unchanged. Existing entries and their cursors stay.
    pub(crate) fn prepare(
        &mut self,
        sources: &[DynamicSource],
        policy: EgressPolicy,
        allow_insecure_http: bool,
    ) -> Result<(), SourceError> {
        let mut built = Vec::new();
        for source in sources {
            let SourceType::Taxii {
                url,
                collection,
                auth,
                page_size,
                poll_timeout,
                stix,
            } = &source.source_type
            else {
                continue;
            };
            if self
                .entries
                .get(&source.id)
                .is_some_and(|entries| entries.iter().any(|entry| entry.definition == *source))
            {
                continue;
            }
            policy.check_url(url).map_err(|err| SourceError {
                source_id: source.id.clone(),
                kind: SourceErrorKind::Fetch(err.to_string()),
            })?;
            let client = build_client(
                &source.id,
                url,
                *page_size,
                auth,
                source.timeout,
                policy,
                allow_insecure_http,
            )?;
            built.push((
                source.id.clone(),
                TaxiiEntry {
                    definition: source.clone(),
                    prepared: Prepared {
                        source_id: source.id.clone(),
                        client,
                        url: url.clone(),
                        collection: collection.clone(),
                        page_size: *page_size,
                        poll_timeout: *poll_timeout,
                        parse_timeout: source.timeout.unwrap_or(super::DEFAULT_SOURCE_TIMEOUT),
                        options: stix.clone(),
                    },
                    poll: None,
                },
            ));
        }
        for (source_id, entry) in built {
            self.entries.entry(source_id).or_default().push(entry);
        }
        Ok(())
    }

    /// Drop entries whose exact definition is no longer declared.
    pub(crate) fn retain(&mut self, sources: &[DynamicSource]) {
        for entries in self.entries.values_mut() {
            entries.retain(|entry| sources.contains(&entry.definition));
        }
        self.entries.retain(|_, entries| !entries.is_empty());
    }

    /// Remove the poll state so the caller can poll without cloning the set.
    ///
    /// The client stays in the entry. On failure the caller puts the state back.
    pub(crate) fn take_poll(
        &mut self,
        source: &DynamicSource,
    ) -> Result<(Prepared, Option<PollState>), SourceError> {
        let entry = self
            .entries
            .get_mut(&source.id)
            .and_then(|entries| entries.iter_mut().find(|entry| entry.definition == *source))
            .ok_or_else(|| SourceError {
                source_id: source.id.clone(),
                kind: SourceErrorKind::Fetch("TAXII source is not prepared".into()),
            })?;
        Ok((entry.prepared.clone(), entry.poll.take()))
    }

    /// Store a poll cursor, unless its entry was dropped in the meantime.
    pub(crate) fn commit(&mut self, source: &DynamicSource, state: PollState) {
        if let Some(entry) = self
            .entries
            .get_mut(&source.id)
            .and_then(|entries| entries.iter_mut().find(|entry| entry.definition == *source))
        {
            entry.poll = Some(state);
        }
    }
}

/// Poll, then return the state that should be stored and the build.
///
/// Pages applied before a failure stay in the set and the cursor stays where it
/// was, so the next poll reads them again and the upsert ignores the repeats.
/// A budget stop, or reaching `poll_timeout` after at least one page, is
/// success when it moves the cursor, and the build covers the pages applied so
/// far. Reaching `poll_timeout` without moving the cursor is a timeout error.
pub(crate) async fn poll(
    prepared: &Prepared,
    previous: Option<PollState>,
    now: &StixTimestamp,
) -> (PollState, Result<StixBuild, SourceError>) {
    let (mut set, previous_cursor) = match previous {
        Some(state) => (state.set, state.added_after),
        None => (IndicatorSet::default(), None),
    };
    let mut filter = TaxiiFilter::new()
        .object_type("indicator")
        .spec_version("2.1")
        .limit(prepared.page_size);
    if let Some(cursor) = previous_cursor.clone() {
        filter = filter.added_after(cursor);
    }
    let budget = PollBudget::for_indicators(prepared.page_size, prepared.options.max_indicators);
    let mut received_ids = HashSet::new();
    let mut received = 0usize;
    let mut last_page_date = None;
    let mut latest_date = None;
    let polled = tokio::time::timeout(
        prepared.poll_timeout,
        prepared.client.poll_object_pages(
            &prepared.url,
            &prepared.collection,
            filter,
            budget,
            |page| {
                received += page.objects.len();
                for object in page.objects {
                    if let StixObject::Sdo(SdoObject::Indicator(indicator)) = object {
                        received_ids.insert(indicator.common.id.to_string());
                        set.upsert(indicator);
                    }
                }
                last_page_date = page.date_added_last;
                if last_page_date.is_some() {
                    latest_date = last_page_date.clone();
                }
            },
        ),
    )
    .await;
    let kept = |set: IndicatorSet| PollState {
        set,
        added_after: previous_cursor.clone(),
    };
    let timed_out = polled.is_err();
    let added_after = match polled.unwrap_or(Ok(PollStop::Budget)) {
        Err(err) => return (kept(set), Err(fetch_error(err.to_string()))),
        Ok(PollStop::Finished) => latest_date.or(previous_cursor.clone()),
        Ok(PollStop::Budget) => {
            // `added_after` is exclusive and objects on the next page can share
            // the last page's date, so the cursor sits one microsecond before it.
            let resume = last_page_date.map(|date| date.adjust_micros(-1));
            match resume {
                Some(cursor) if previous_cursor.as_ref().is_none_or(|prev| cursor > *prev) => {
                    tracing::warn!(
                        source_id = %prepared.source_id,
                        objects = received,
                        added_after = %cursor.to_rfc3339(),
                        timed_out,
                        "TAXII poll stopped at its budget or poll_timeout; the next refresh continues from the cursor"
                    );
                    Some(cursor)
                }
                _ if timed_out => {
                    return (
                        kept(set),
                        Err(SourceError {
                            source_id: String::new(),
                            kind: SourceErrorKind::Timeout,
                        }),
                    );
                }
                _ => {
                    let err = TaxiiError::PollBudgetExceeded {
                        max_pages: budget.max_pages,
                        max_objects: budget.max_objects,
                    };
                    return (
                        kept(set),
                        Err(fetch_error(format!(
                            "{err}, and the last page did not advance X-TAXII-Date-Added-Last, so the next poll cannot continue"
                        ))),
                    );
                }
            }
        }
    };
    let options = prepared.options.clone();
    let now = now.clone();
    let built = super::run_blocking(prepared.parse_timeout, move |deadline| {
        let built = set.build_until(&options, &now, Some(&received_ids), deadline);
        Ok((set, built))
    })
    .await;
    match built {
        Ok((set, Ok((value, skips, active)))) => (
            PollState { set, added_after },
            Ok(StixBuild {
                value,
                skips,
                active,
                objects: received,
            }),
        ),
        Ok((set, Err(err))) => (kept(set), Err(err)),
        Err(err) => (
            PollState {
                set: IndicatorSet::default(),
                added_after: None,
            },
            Err(err),
        ),
    }
}

fn fetch_error(message: String) -> SourceError {
    SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Fetch(message),
    }
}

fn build_client(
    source_id: &str,
    url: &str,
    page_size: usize,
    auth: &TaxiiAuthConfig,
    timeout: Option<Duration>,
    policy: EgressPolicy,
    allow_insecure_http: bool,
) -> Result<TaxiiClient, SourceError> {
    let parse_options = ParseOptions {
        allow_custom: true,
        max_object_count: page_size.saturating_mul(2),
        ..ParseOptions::default()
    };
    let permit = move |ip: IpAddr| policy.permit_ip(ip).is_ok();
    let mut config = TaxiiClientConfig::new(url)
        .allow_insecure_http(allow_insecure_http)
        .max_response_bytes(MAX_RESPONSE_BYTES)
        .parse_options(parse_options)
        .clock_skew_correction(false)
        .address_filter(Arc::new(permit));
    if let Some(timeout) = timeout {
        config = config.timeout(timeout);
    }
    config = apply_auth(config, auth, source_id)?;
    TaxiiClient::new(config).map_err(|err| SourceError {
        source_id: source_id.to_owned(),
        kind: SourceErrorKind::Fetch(err.to_string()),
    })
}

fn apply_auth(
    config: TaxiiClientConfig,
    auth: &TaxiiAuthConfig,
    source_id: &str,
) -> Result<TaxiiClientConfig, SourceError> {
    let read = |name: &str| {
        std::env::var(name).map_err(|_| SourceError {
            source_id: source_id.to_owned(),
            kind: SourceErrorKind::Fetch(format!("environment variable `{name}` is not set")),
        })
    };
    if let Some(name) = &auth.bearer_token_env {
        return Ok(config.auth(BearerAuth::new(read(name)?)));
    }
    if let (Some(user_env), Some(password_env)) = (&auth.basic_user_env, &auth.basic_password_env) {
        return Ok(config.auth(BasicAuth::new(read(user_env)?, read(password_env)?)));
    }
    if auth.basic_user_env.is_some() || auth.basic_password_env.is_some() {
        return Err(SourceError {
            source_id: source_id.to_owned(),
            kind: SourceErrorKind::Fetch(
                "TAXII basic auth requires basic_user_env and basic_password_env".into(),
            ),
        });
    }
    if let Some(name) = &auth.api_key_env {
        let header = auth
            .api_key_header
            .clone()
            .unwrap_or_else(|| "X-API-Key".to_owned());
        return Ok(config.auth(ApiKeyHeader::new(header, read(name)?)));
    }
    Ok(config)
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../tests/common/taxii.rs"]
mod test_server;

#[cfg(test)]
mod tests {
    use rsigma_eval::pipeline::sources::{DEFAULT_TAXII_POLL_TIMEOUT, ErrorPolicy, RefreshPolicy};

    use super::*;
    use crate::sources::SourceErrorKind;

    fn source(url: &str, auth: TaxiiAuthConfig) -> DynamicSource {
        DynamicSource {
            id: "ti".to_owned(),
            source_type: SourceType::Taxii {
                url: url.to_owned(),
                collection: "91a7b528-80eb-42ed-a74d-c6fbd5a26116".to_owned(),
                auth,
                page_size: 10,
                poll_timeout: DEFAULT_TAXII_POLL_TIMEOUT,
                stix: StixOptions::all(),
            },
            refresh: RefreshPolicy::OnDemand,
            timeout: Some(Duration::from_secs(5)),
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        }
    }

    fn cursor() -> PollState {
        PollState {
            set: IndicatorSet::default(),
            added_after: Some(TaxiiTimestamp::parse("2024-01-01T00:00:00Z").unwrap()),
        }
    }

    fn prepare(sources: &mut TaxiiSources, source: &DynamicSource) -> Result<(), SourceError> {
        sources.prepare(
            std::slice::from_ref(source),
            EgressPolicy::permissive(),
            true,
        )
    }

    #[test]
    fn re_preparing_the_same_set_keeps_the_poll_cursor() {
        let declared = source("http://127.0.0.1:9/ti", TaxiiAuthConfig::default());
        let mut sources = TaxiiSources::default();
        prepare(&mut sources, &declared).expect("prepare");
        sources.commit(&declared, cursor());

        prepare(&mut sources, &declared).expect("prepare again");
        let (_, poll) = sources.take_poll(&declared).expect("still prepared");
        assert_eq!(
            poll.and_then(|state| state.added_after),
            Some(TaxiiTimestamp::parse("2024-01-01T00:00:00Z").unwrap())
        );
    }

    #[test]
    fn a_changed_definition_is_added_beside_the_old_one_until_retain() {
        let old = source("http://127.0.0.1:9/old", TaxiiAuthConfig::default());
        let new = source("http://127.0.0.1:9/new", TaxiiAuthConfig::default());
        let mut sources = TaxiiSources::default();
        prepare(&mut sources, &old).expect("prepare old");
        prepare(&mut sources, &new).expect("prepare new");
        assert_eq!(sources.entries["ti"].len(), 2);
        sources.take_poll(&old).expect("old is prepared");
        sources.take_poll(&new).expect("new is prepared");

        sources.retain(std::slice::from_ref(&new));
        assert_eq!(sources.entries["ti"].len(), 1);
        assert!(sources.take_poll(&old).is_err());
        sources.take_poll(&new).expect("new survives");
    }

    #[test]
    fn commit_after_retain_writes_nothing() {
        let declared = source("http://127.0.0.1:9/ti", TaxiiAuthConfig::default());
        let mut sources = TaxiiSources::default();
        prepare(&mut sources, &declared).expect("prepare");
        sources.retain(&[]);
        sources.commit(&declared, cursor());
        let err = sources.take_poll(&declared).expect_err("the entry is gone");
        assert!(matches!(err.kind, SourceErrorKind::Fetch(_)));
    }

    #[test]
    fn a_failing_prepare_leaves_the_previous_entries() {
        let declared = source("http://127.0.0.1:9/ti", TaxiiAuthConfig::default());
        let missing = source(
            "http://127.0.0.1:9/other",
            TaxiiAuthConfig {
                bearer_token_env: Some("RSIGMA_TEST_MISSING_TOKEN_5F3F8DF0".to_owned()),
                ..TaxiiAuthConfig::default()
            },
        );
        let mut sources = TaxiiSources::default();
        prepare(&mut sources, &declared).expect("prepare");
        let err = sources
            .prepare(
                &[declared.clone(), missing],
                EgressPolicy::permissive(),
                true,
            )
            .expect_err("the credential variable is missing");
        assert!(
            err.to_string()
                .contains("RSIGMA_TEST_MISSING_TOKEN_5F3F8DF0")
        );
        assert_eq!(sources.entries["ti"].len(), 1);
        sources.take_poll(&declared).expect("the old entry stays");
    }
}

#[cfg(test)]
mod build_deadline {
    use rsigma_eval::pipeline::sources::{DEFAULT_TAXII_POLL_TIMEOUT, ErrorPolicy, RefreshPolicy};

    use super::test_server as server;
    use super::*;
    use crate::sources::SourceErrorKind;

    const COLLECTION: &str = "91a7b528-80eb-42ed-a74d-c6fbd5a26116";

    #[tokio::test]
    async fn a_build_past_its_deadline_keeps_the_pages_it_applied() {
        let server = server::Server::start(COLLECTION).await;
        server.push(
            "2024-01-01T00:00:00.000001Z",
            server::indicator(
                1,
                "2024-01-01T00:00:00.000Z",
                "[ipv4-addr:value = '198.51.100.7']",
                "",
            ),
        );
        let declared = DynamicSource {
            id: "ti".to_owned(),
            source_type: SourceType::Taxii {
                url: server.url.clone(),
                collection: COLLECTION.to_owned(),
                auth: TaxiiAuthConfig::default(),
                page_size: 10,
                poll_timeout: DEFAULT_TAXII_POLL_TIMEOUT,
                stix: StixOptions::all(),
            },
            refresh: RefreshPolicy::OnDemand,
            timeout: Some(Duration::from_secs(30)),
            on_error: ErrorPolicy::Fail,
            required: true,
            default: None,
            wildcards: false,
        };
        let mut sources = TaxiiSources::default();
        sources
            .prepare(
                std::slice::from_ref(&declared),
                EgressPolicy::permissive(),
                true,
            )
            .expect("prepare");
        let (mut prepared, previous) = sources.take_poll(&declared).expect("prepared");
        assert_eq!(prepared.parse_timeout, Duration::from_secs(30));
        prepared.parse_timeout = Duration::ZERO;
        let now = StixTimestamp::parse("2026-06-01T00:00:00.000Z").unwrap();

        let (mut state, built) = poll(&prepared, previous, &now).await;
        let err = built.expect_err("no time to build");
        assert!(matches!(err.kind, SourceErrorKind::Timeout), "{err:?}");
        assert_eq!(state.added_after, None, "the cursor does not move");
        let (value, _, active) = state.set.build(&StixOptions::all(), &now, None);
        assert_eq!(active, 1, "the applied page is kept");
        assert_eq!(value["ipv4"], serde_json::json!(["198.51.100.7"]));
    }
}
