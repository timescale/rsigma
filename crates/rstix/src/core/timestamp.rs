//! Timestamp types for STIX objects and TAXII-compatible RFC 3339 wire values.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime};

use crate::core::error::TimestampError;

/// The fractional digits of `input`, a timestamp [`parse_utc`] accepted,
/// and so never fewer than `nanos` needs: a leap second is held as the
/// nanosecond before it. RFC 3339 allows any one-byte separator between
/// the date and the time, so the seconds always end at byte 19.
fn fraction_digits(input: &str, nanos: u32) -> u8 {
    let written = input
        .get(19..input.len() - 1)
        .and_then(|rest| rest.strip_prefix('.'))
        .map_or(0, |frac| u8::try_from(frac.len()).unwrap_or(u8::MAX));
    let mut needed = 9;
    let mut rest = nanos;
    while needed > 0 && rest.is_multiple_of(10) {
        needed -= 1;
        rest /= 10;
    }
    written.max(needed)
}

fn parse_utc(input: &str) -> Result<OffsetDateTime, TimestampError> {
    if !input.ends_with('Z') {
        return Err(TimestampError::Invalid(input.to_owned()));
    }
    OffsetDateTime::parse(input, &Rfc3339).map_err(|_| TimestampError::Invalid(input.to_owned()))
}

/// STIX timestamp preserving fractional precision.
#[derive(Clone, Debug)]
pub struct StixTimestamp {
    inner: OffsetDateTime,
    subsec_digits: u8,
}

impl PartialEq for StixTimestamp {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for StixTimestamp {}

impl PartialOrd for StixTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for StixTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl Hash for StixTimestamp {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

impl StixTimestamp {
    /// Current UTC timestamp.
    pub fn now() -> Self {
        let dt = OffsetDateTime::now_utc();
        Self {
            inner: dt,
            subsec_digits: 3,
        }
    }

    /// Construct from datetime.
    pub fn from_datetime(dt: OffsetDateTime) -> Self {
        Self {
            inner: dt,
            subsec_digits: 3,
        }
    }

    /// Parse STIX timestamp from RFC3339 UTC input.
    pub fn parse(s: &str) -> Result<Self, TimestampError> {
        let inner = parse_utc(s)?;
        Ok(Self {
            inner,
            subsec_digits: fraction_digits(s, inner.nanosecond()),
        })
    }

    /// Access underlying datetime.
    pub const fn as_datetime(&self) -> OffsetDateTime {
        self.inner
    }

    /// Format preserving parsed fractional precision when possible.
    pub fn to_rfc3339(&self) -> String {
        let date = self.inner.date();
        let time = self.inner.time();
        let (year, month, day) = date.to_calendar_date();
        let month = u8::from(month);
        if self.subsec_digits == 0 {
            return format!(
                "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
                time.hour(),
                time.minute(),
                time.second()
            );
        }

        let nanos = time.nanosecond();
        let digits = usize::from(self.subsec_digits).min(9);
        let mut frac = format!("{nanos:09}");
        frac.truncate(digits);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{frac}Z",
            time.hour(),
            time.minute(),
            time.second()
        )
    }
}

fn rfc3339_min() -> OffsetDateTime {
    Date::from_calendar_date(0, Month::January, 1)
        .map(|date| date.midnight().assume_utc())
        .unwrap_or(PrimitiveDateTime::MIN.assume_utc())
}

fn rfc3339_max() -> OffsetDateTime {
    Date::from_calendar_date(9999, Month::December, 31)
        .and_then(|date| date.with_hms_micro(23, 59, 59, 999_999))
        .map(PrimitiveDateTime::assume_utc)
        .unwrap_or(PrimitiveDateTime::MAX.assume_utc())
}

/// TAXII timestamp normalized to six fractional digits.
///
/// Digits past the microsecond are dropped on construction, so a value
/// compares equal to the one its [`to_rfc3339`](Self::to_rfc3339) form parses to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TaxiiTimestamp(OffsetDateTime);

fn truncate_to_micros(dt: OffsetDateTime) -> OffsetDateTime {
    dt.replace_nanosecond(dt.nanosecond() / 1_000 * 1_000)
        .unwrap_or(dt)
}

impl TaxiiTimestamp {
    /// Current UTC timestamp.
    pub fn now() -> Self {
        Self::from_datetime(OffsetDateTime::now_utc())
    }

    /// Construct from datetime, dropping digits past the microsecond.
    pub fn from_datetime(dt: OffsetDateTime) -> Self {
        Self(truncate_to_micros(dt))
    }

    /// Parse TAXII timestamp from RFC3339 UTC input.
    ///
    /// Fractional digits past the sixth are dropped.
    pub fn parse(s: &str) -> Result<Self, TimestampError> {
        parse_utc(s).map(Self::from_datetime)
    }

    /// Shift by `delta` whole seconds (for HTTP `Date` clock skew correction).
    ///
    /// A result outside the RFC 3339 range (years 0000 to 9999) saturates at
    /// the nearest end of that range.
    pub fn adjust_seconds(&self, delta: i64) -> Self {
        self.saturating_shift(time::Duration::seconds(delta))
    }

    /// Shift by `delta` microseconds, the precision TAXII timestamps carry.
    ///
    /// A result outside the RFC 3339 range saturates like
    /// [`adjust_seconds`](Self::adjust_seconds).
    pub fn adjust_micros(&self, delta: i64) -> Self {
        self.saturating_shift(time::Duration::microseconds(delta))
    }

    /// Shift by `delta` whole seconds, or `None` when the result falls outside
    /// the RFC 3339 range (years 0000 to 9999).
    pub fn checked_adjust_seconds(&self, delta: i64) -> Option<Self> {
        self.checked_shift(time::Duration::seconds(delta))
    }

    /// Shift by `delta` microseconds, or `None` when the result falls outside
    /// the RFC 3339 range.
    pub fn checked_adjust_micros(&self, delta: i64) -> Option<Self> {
        self.checked_shift(time::Duration::microseconds(delta))
    }

    fn checked_shift(&self, delta: time::Duration) -> Option<Self> {
        let shifted = self.0.checked_add(delta)?;
        (rfc3339_min()..=rfc3339_max())
            .contains(&shifted)
            .then_some(Self(shifted))
    }

    fn saturating_shift(&self, delta: time::Duration) -> Self {
        self.checked_shift(delta).unwrap_or_else(|| {
            if delta.is_negative() {
                Self(rfc3339_min())
            } else {
                Self(rfc3339_max())
            }
        })
    }

    /// Format with exactly six fractional digits.
    pub fn to_rfc3339(&self) -> String {
        let date = self.0.date();
        let time = self.0.time();
        let (year, month, day) = date.to_calendar_date();
        let month = u8::from(month);
        let micros = time.nanosecond() / 1_000;
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
            time.hour(),
            time.minute(),
            time.second()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stix_timestamp_round_trip_fraction() {
        let ts = StixTimestamp::parse("2014-02-20T09:16:08.989000Z").expect("valid");
        assert_eq!(ts.to_rfc3339(), "2014-02-20T09:16:08.989000Z");
    }

    #[test]
    fn stix_timestamp_round_trip_bare_z() {
        let ts = StixTimestamp::parse("2016-01-20T12:31:12Z").expect("valid");
        assert_eq!(ts.to_rfc3339(), "2016-01-20T12:31:12Z");
    }

    #[test]
    fn taxii_timestamp_normalizes_to_six_digits() {
        let ts = TaxiiTimestamp::parse("2024-01-01T00:00:00.000Z").expect("valid");
        assert_eq!(ts.to_rfc3339(), "2024-01-01T00:00:00.000000Z");
    }

    #[test]
    fn taxii_timestamp_adjust_micros_crosses_a_second() {
        let ts = TaxiiTimestamp::parse("2024-01-01T00:00:01.000000Z").expect("valid");
        assert_eq!(
            ts.adjust_micros(-1).to_rfc3339(),
            "2024-01-01T00:00:00.999999Z"
        );
        assert!(ts.adjust_micros(-1) < ts);
    }

    #[test]
    fn taxii_timestamp_drops_digits_past_the_microsecond() {
        let ts = TaxiiTimestamp::parse("9999-12-31T23:59:59.929999999Z").expect("valid");
        assert_eq!(ts.to_rfc3339(), "9999-12-31T23:59:59.929999Z");
        assert_eq!(TaxiiTimestamp::parse(&ts.to_rfc3339()).unwrap(), ts);
        let now = TaxiiTimestamp::now();
        assert_eq!(TaxiiTimestamp::parse(&now.to_rfc3339()).unwrap(), now);
    }

    #[test]
    fn taxii_timestamp_adjust_saturates_at_the_rfc3339_range() {
        let max = TaxiiTimestamp::parse("9999-12-31T23:59:59.999999Z").expect("valid");
        let min = TaxiiTimestamp::parse("0000-01-01T00:00:00Z").expect("valid");
        for delta in [1, 86_400, i64::MAX] {
            assert_eq!(max.adjust_seconds(delta), max);
            assert_eq!(max.adjust_micros(delta), max);
            assert_eq!(max.checked_adjust_seconds(delta), None);
            assert_eq!(max.checked_adjust_micros(delta), None);
        }
        for delta in [-1, -86_400, i64::MIN] {
            assert_eq!(min.adjust_seconds(delta), min);
            assert_eq!(min.adjust_micros(delta), min);
            assert_eq!(min.checked_adjust_seconds(delta), None);
            assert_eq!(min.checked_adjust_micros(delta), None);
        }
        assert_eq!(
            max.adjust_micros(-1).to_rfc3339(),
            "9999-12-31T23:59:59.999998Z"
        );
        assert_eq!(
            min.adjust_micros(1).to_rfc3339(),
            "0000-01-01T00:00:00.000001Z"
        );
        assert_eq!(
            min.adjust_seconds(i64::MAX).to_rfc3339(),
            "9999-12-31T23:59:59.999999Z"
        );
        assert_eq!(
            max.adjust_seconds(i64::MIN).to_rfc3339(),
            "0000-01-01T00:00:00.000000Z"
        );
    }

    #[test]
    fn stix_timestamp_preserves_common_fraction_widths() {
        let cases = [
            ("2024-01-01T00:00:00.1Z", "2024-01-01T00:00:00.1Z"),
            ("2024-01-01T00:00:00.123Z", "2024-01-01T00:00:00.123Z"),
            ("2024-01-01T00:00:00.123456Z", "2024-01-01T00:00:00.123456Z"),
            (
                "2024-01-01T00:00:00.123456789Z",
                "2024-01-01T00:00:00.123456789Z",
            ),
            ("2024-01-01T00:00:00Z", "2024-01-01T00:00:00Z"),
        ];
        for (input, expected) in cases {
            let parsed = StixTimestamp::parse(input).expect("valid timestamp");
            assert_eq!(parsed.to_rfc3339(), expected);
        }
    }

    #[test]
    fn stix_timestamp_keeps_its_fraction_with_any_separator() {
        for (input, expected) in [
            ("4894-11-21P15:55:06.010Z", "4894-11-21T15:55:06.010Z"),
            ("2024-01-01t00:00:00.5Z", "2024-01-01T00:00:00.5Z"),
            ("2024-01-01 00:00:00.123456Z", "2024-01-01T00:00:00.123456Z"),
            ("2024-01-01 00:00:00Z", "2024-01-01T00:00:00Z"),
        ] {
            let parsed = StixTimestamp::parse(input).expect("valid timestamp");
            assert_eq!(parsed.to_rfc3339(), expected);
            assert_eq!(StixTimestamp::parse(&parsed.to_rfc3339()).unwrap(), parsed);
        }
    }

    #[test]
    fn stix_timestamp_writes_a_leap_second_as_the_instant_it_holds() {
        let parsed = StixTimestamp::parse("2016-12-31T23:59:60Z").expect("valid leap second");
        assert_eq!(parsed.to_rfc3339(), "2016-12-31T23:59:59.999999999Z");
        assert_eq!(StixTimestamp::parse(&parsed.to_rfc3339()).unwrap(), parsed);
        let parsed = StixTimestamp::parse("2016-12-31T23:59:60.5Z").expect("valid leap second");
        assert_eq!(StixTimestamp::parse(&parsed.to_rfc3339()).unwrap(), parsed);
    }

    #[test]
    fn stix_timestamp_compares_by_instant_only() {
        let bare = StixTimestamp::parse("2016-01-20T12:31:12Z").expect("valid");
        let padded = StixTimestamp::parse("2016-01-20T12:31:12.000Z").expect("valid");
        assert_eq!(bare, padded);
        assert_eq!(bare.cmp(&padded), Ordering::Equal);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn stix_timestamp_serde_preserves_precision() {
        let ts = StixTimestamp::parse("2017-05-31T21:32:29.203Z").expect("valid");
        let encoded = serde_json::to_string(&ts).expect("serialize");
        assert_eq!(encoded, "\"2017-05-31T21:32:29.203Z\"");
        let decoded: StixTimestamp = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, ts);
        assert!(serde_json::from_str::<StixTimestamp>("\"2017-05-31 21:32:29\"").is_err());
    }

    #[test]
    #[cfg(feature = "serde")]
    fn taxii_timestamp_serde_uses_six_digits() {
        let ts = TaxiiTimestamp::parse("2024-01-01T00:00:00Z").expect("valid");
        let encoded = serde_json::to_string(&ts).expect("serialize");
        assert_eq!(encoded, "\"2024-01-01T00:00:00.000000Z\"");
        let decoded: TaxiiTimestamp = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, ts);
    }
}
