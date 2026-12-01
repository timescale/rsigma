//! NATS push source resolver: subscribes to a NATS subject for live updates.

use std::time::Instant;

use rsigma_eval::pipeline::sources::{DataFormat, ExtractExpr};

use super::extract::apply_extract;
use super::file::{ParseLimits, parse_data_with};
use super::{MAX_SOURCE_RESPONSE_BYTES, ResolvedValue, SourceError, SourceErrorKind};

/// Check that a NATS payload does not exceed the size limit.
fn check_payload_size(payload: &[u8], max_bytes: usize) -> Result<(), SourceError> {
    if payload.len() > max_bytes {
        return Err(SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::ResourceLimit(format!(
                "NATS message payload ({} bytes) exceeds {} byte limit",
                payload.len(),
                max_bytes
            )),
        });
    }
    Ok(())
}

/// Resolve a NATS source by connecting and fetching the latest message.
///
/// For the initial resolution, this connects to the NATS server at `url` with
/// the authentication and TLS settings of `connect` and subscribes briefly to
/// the subject. For push sources, the initial value may be Null if no message
/// is immediately available; the refresh scheduler will handle ongoing
/// updates via subscription.
#[cfg(feature = "nats")]
pub async fn resolve_nats_initial(
    connect: &crate::NatsConnectConfig,
    url: &str,
    subject: &str,
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
) -> Result<ResolvedValue, SourceError> {
    use futures::StreamExt;

    let client = connect.connect_to(url).await.map_err(|e| SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Fetch(format!(
            "failed to connect to NATS at {}: {e}",
            crate::egress::display_url(url)
        )),
    })?;

    let mut sub = client
        .subscribe(subject.to_string())
        .await
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("failed to subscribe to '{subject}': {e}")),
        })?;

    let data = match tokio::time::timeout(std::time::Duration::from_secs(1), sub.next()).await {
        Ok(Some(msg)) => parse_pushed(msg.payload, format, extract_expr.cloned()).await?,
        _ => serde_json::Value::Null,
    };

    Ok(ResolvedValue {
        data,
        resolved_at: Instant::now(),
        from_cache: false,
    })
}

/// Parse a raw NATS message payload into a resolved value.
///
/// Rejects payloads exceeding `MAX_SOURCE_RESPONSE_BYTES`, and parses under
/// [`ParseLimits`] for that cap with no deadline.
#[cfg(feature = "nats")]
pub fn parse_nats_message(
    payload: &[u8],
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
) -> Result<serde_json::Value, SourceError> {
    parse_nats_message_until(payload, format, extract_expr, None)
}

/// [`parse_nats_message`] failing with a timeout once `deadline` has passed.
#[cfg(feature = "nats")]
fn parse_nats_message_until(
    payload: &[u8],
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
    deadline: Option<Instant>,
) -> Result<serde_json::Value, SourceError> {
    check_payload_size(payload, MAX_SOURCE_RESPONSE_BYTES)?;
    let raw = std::str::from_utf8(payload).map_err(|e| SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::Parse(format!("NATS message is not valid UTF-8: {e}")),
    })?;
    let parsed = parse_data_with(
        raw,
        format,
        &ParseLimits::new(MAX_SOURCE_RESPONSE_BYTES, deadline),
    )?;
    if let Some(expr) = extract_expr {
        apply_extract(&parsed, expr)
    } else {
        Ok(parsed)
    }
}

/// Parse a NATS message payload on the blocking pool within the default
/// source timeout.
#[cfg(feature = "nats")]
pub(crate) async fn parse_pushed(
    payload: impl AsRef<[u8]> + Send + 'static,
    format: DataFormat,
    extract_expr: Option<ExtractExpr>,
) -> Result<serde_json::Value, SourceError> {
    super::run_blocking(super::DEFAULT_SOURCE_TIMEOUT, move |deadline| {
        parse_nats_message_until(payload.as_ref(), format, extract_expr.as_ref(), deadline)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::super::test_payloads::{
        WIDE_CSV_ROWS, is_csv_output_limit, is_yaml_node_limit, wide_csv, yaml_alias_bomb,
    };
    use super::*;

    #[tokio::test]
    async fn long_headers_many_rows_rejected() {
        let err = parse_pushed(wide_csv(WIDE_CSV_ROWS), DataFormat::Csv, None)
            .await
            .expect_err("the rows repeat more names than the cap allows");
        assert!(is_csv_output_limit(&err), "{err}");
        let err = parse_nats_message(wide_csv(WIDE_CSV_ROWS).as_bytes(), DataFormat::Csv, None)
            .expect_err("the same payload fails outside the blocking pool");
        assert!(is_csv_output_limit(&err), "{err}");
    }

    #[tokio::test]
    async fn yaml_alias_bomb_rejected() {
        let err = parse_pushed(yaml_alias_bomb(), DataFormat::Yaml, None)
            .await
            .expect_err("the aliases expand past the value limit");
        assert!(is_yaml_node_limit(&err), "{err}");
    }

    #[tokio::test]
    async fn timed_parse_stops() {
        let (result, finished) = super::super::parse_probe::with_no_parse_time(parse_pushed(
            wide_csv(10),
            DataFormat::Csv,
            None,
        ))
        .await;
        let err = result.expect_err("no time to parse");
        assert!(matches!(err.kind, SourceErrorKind::Timeout), "{err}");
        assert!(finished, "the parse returned before the resolve did");
    }
}
