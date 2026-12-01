//! File source resolver: reads data from local files.

use std::path::Path;
use std::time::{Duration, Instant};

use rsigma_eval::pipeline::sources::{DataFormat, ExtractExpr};
use serde::de::{self, DeserializeSeed, Deserializer as _, Visitor};

use super::extract::apply_extract;
use super::{MAX_SOURCE_RESPONSE_BYTES, ParseClock, ResolvedValue, SourceError, SourceErrorKind};

/// Most data rows a `format: csv` payload may hold.
pub const MAX_CSV_ROWS: usize = 100_000;

/// Most columns a `format: csv` payload may have.
pub const MAX_CSV_COLUMNS: usize = 256;

/// Longest column name a `format: csv` payload may have, in bytes.
pub const MAX_CSV_HEADER_BYTES: usize = 256;

/// Most values a `format: yaml` payload may hold once its aliases are expanded.
pub const MAX_YAML_NODES: usize = 1_000_000;

/// How many times its payload size cap a parsed value may take. Every CSV row
/// repeats the column names, and a YAML alias repeats the value it names, so
/// the parsed value can be far larger than the payload.
pub const PARSE_OUTPUT_FACTOR: usize = 4;

/// Bounds on parsing one source payload.
#[derive(Debug, Clone, Copy)]
pub struct ParseLimits {
    /// The size cap the payload was read under. The text a parsed CSV or
    /// YAML value holds may be at most [`PARSE_OUTPUT_FACTOR`] times this.
    pub input_cap: usize,
    /// When the parse must stop with [`SourceErrorKind::Timeout`].
    pub deadline: Option<Instant>,
}

impl ParseLimits {
    /// Limits for a payload read under `input_cap` bytes.
    pub fn new(input_cap: usize, deadline: Option<Instant>) -> Self {
        Self {
            input_cap,
            deadline,
        }
    }

    /// Limits for `raw` when it was read without a size cap: the cap is the
    /// larger of its length and [`MAX_SOURCE_RESPONSE_BYTES`].
    pub fn for_payload(raw: &str, deadline: Option<Instant>) -> Self {
        Self::new(raw.len().max(MAX_SOURCE_RESPONSE_BYTES), deadline)
    }

    fn max_output_bytes(&self) -> usize {
        self.input_cap.saturating_mul(PARSE_OUTPUT_FACTOR)
    }
}

/// Resolve a file source by reading and parsing the file at `path`.
///
/// The parse fails with a timeout after the 30-second default source timeout.
pub async fn resolve_file(
    path: &Path,
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
) -> Result<ResolvedValue, SourceError> {
    resolve_file_within(path, format, extract_expr, super::DEFAULT_SOURCE_TIMEOUT).await
}

/// [`resolve_file`] with the parse bounded by `parse_timeout`.
pub(crate) async fn resolve_file_within(
    path: &Path,
    format: DataFormat,
    extract_expr: Option<&ExtractExpr>,
    parse_timeout: Duration,
) -> Result<ResolvedValue, SourceError> {
    let contents = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Fetch(format!("failed to read {}: {e}", path.display())),
        })?;

    let parsed = super::run_blocking(parse_timeout, move |deadline| {
        parse_data_with(
            &contents,
            format,
            &ParseLimits::for_payload(&contents, deadline),
        )
    })
    .await?;

    let data = if let Some(expr) = extract_expr {
        apply_extract(&parsed, expr)?
    } else {
        parsed
    };

    Ok(ResolvedValue {
        data,
        resolved_at: Instant::now(),
        from_cache: false,
    })
}

/// Parse raw string data according to the specified format, under
/// [`ParseLimits::for_payload`] with no deadline.
pub fn parse_data(raw: &str, format: DataFormat) -> Result<serde_json::Value, SourceError> {
    parse_data_with(raw, format, &ParseLimits::for_payload(raw, None))
}

/// Parse raw string data according to the specified format, under `limits`.
///
/// A CSV payload may have at most [`MAX_CSV_ROWS`] rows and
/// [`MAX_CSV_COLUMNS`] columns, each named in at most
/// [`MAX_CSV_HEADER_BYTES`] bytes. A YAML payload may expand to at most
/// [`MAX_YAML_NODES`] values. The text either holds once parsed may be at most
/// [`PARSE_OUTPUT_FACTOR`] times [`ParseLimits::input_cap`]. Past a limit the
/// parse fails with [`SourceErrorKind::ResourceLimit`], and past the deadline
/// with [`SourceErrorKind::Timeout`].
pub fn parse_data_with(
    raw: &str,
    format: DataFormat,
    limits: &ParseLimits,
) -> Result<serde_json::Value, SourceError> {
    match format {
        DataFormat::Json => parse_json(raw, limits),
        DataFormat::Yaml => {
            check_yaml_size(raw, limits)?;
            let yaml: yaml_serde::Value = yaml_serde::from_str(raw).map_err(|e| SourceError {
                source_id: String::new(),
                kind: SourceErrorKind::Parse(format!("invalid YAML: {e}")),
            })?;
            Ok(super::yaml_value_to_json(&yaml))
        }
        DataFormat::Lines => {
            let mut clock = ParseClock::new(limits.deadline);
            let mut lines = Vec::new();
            for line in raw.lines().filter(|l| !l.is_empty()) {
                clock.tick()?;
                lines.push(serde_json::Value::String(line.to_string()));
            }
            Ok(serde_json::Value::Array(lines))
        }
        DataFormat::Stix => {
            #[cfg(feature = "stix-source")]
            {
                let built = super::stix::build_until(
                    raw,
                    &rsigma_eval::pipeline::sources::StixOptions::all(),
                    &rstix::core::StixTimestamp::now(),
                    limits.deadline,
                )?;
                Ok(built.value)
            }
            #[cfg(not(feature = "stix-source"))]
            {
                Err(SourceError {
                    source_id: String::new(),
                    kind: SourceErrorKind::Parse(
                        "STIX source format requires the stix-source feature".into(),
                    ),
                })
            }
        }
        DataFormat::Csv => parse_csv(raw, limits),
    }
}

fn resource_limit(message: String) -> SourceError {
    SourceError {
        source_id: String::new(),
        kind: SourceErrorKind::ResourceLimit(message),
    }
}

fn parse_csv(raw: &str, limits: &ParseLimits) -> Result<serde_json::Value, SourceError> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(raw.as_bytes());
    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Parse(format!("CSV header error: {e}")),
        })?
        .iter()
        .map(|h| h.to_string())
        .collect();
    if headers.len() > MAX_CSV_COLUMNS {
        return Err(resource_limit(format!(
            "CSV has {} columns, over the {MAX_CSV_COLUMNS} column limit",
            headers.len()
        )));
    }
    if let Some((index, header)) = headers
        .iter()
        .enumerate()
        .find(|(_, header)| header.len() > MAX_CSV_HEADER_BYTES)
    {
        return Err(resource_limit(format!(
            "CSV column {} name is {} bytes, over the {MAX_CSV_HEADER_BYTES} byte limit",
            index + 1,
            header.len()
        )));
    }

    let max_output = limits.max_output_bytes();
    let mut output = 0usize;
    let mut clock = ParseClock::new(limits.deadline);
    let mut rows = Vec::new();
    for result in reader.records() {
        clock.tick()?;
        if rows.len() == MAX_CSV_ROWS {
            return Err(resource_limit(format!(
                "CSV has more than {MAX_CSV_ROWS} rows"
            )));
        }
        let record = result.map_err(|e| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Parse(format!("CSV row error: {e}")),
        })?;
        let mut obj = serde_json::Map::with_capacity(headers.len());
        for (header, value) in headers.iter().zip(record.iter()) {
            output = output.saturating_add(header.len() + value.len());
            if output > max_output {
                return Err(resource_limit(format!(
                    "CSV rows hold more than {max_output} bytes of names and values"
                )));
            }
            obj.insert(header.clone(), serde_json::Value::String(value.to_string()));
        }
        rows.push(serde_json::Value::Object(obj));
    }
    Ok(serde_json::Value::Array(rows))
}

/// Why a bounded deserialization stopped early.
struct Stop {
    clock: ParseClock,
    /// The limit error, set when a seed gave up on its own rather than on
    /// malformed input.
    error: Option<SourceError>,
}

impl Stop {
    fn new(deadline: Option<Instant>) -> Self {
        Self {
            clock: ParseClock::new(deadline),
            error: None,
        }
    }

    fn tick<E: de::Error>(&mut self) -> Result<(), E> {
        self.clock.tick().map_err(|err| self.fail(err))
    }

    fn fail<E: de::Error>(&mut self, err: SourceError) -> E {
        let message = err.kind.to_string();
        self.error = Some(err);
        E::custom(message)
    }

    /// The limit error when one stopped the parse, else a parse error.
    fn into_error(self, parse: impl FnOnce() -> String) -> SourceError {
        self.error.unwrap_or_else(|| SourceError {
            source_id: String::new(),
            kind: SourceErrorKind::Parse(parse()),
        })
    }
}

fn parse_json(raw: &str, limits: &ParseLimits) -> Result<serde_json::Value, SourceError> {
    let mut stop = Stop::new(limits.deadline);
    let mut de = serde_json::Deserializer::from_str(raw);
    let parsed = JsonSeed(&mut stop)
        .deserialize(&mut de)
        .and_then(|value| de.end().map(|()| value));
    parsed.map_err(|e| stop.into_error(|| format!("invalid JSON: {e}")))
}

/// Builds a [`serde_json::Value`] as `serde_json` does, reading the parse
/// clock at every value.
struct JsonSeed<'a>(&'a mut Stop);

impl<'de> DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonSeed<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.0.tick()?;
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.0.tick()?;
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.0.tick()?;
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.0.tick()?;
        Ok(serde_json::Number::from_f64(v)
            .map_or(serde_json::Value::Null, serde_json::Value::Number))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.visit_string(v.to_owned())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.0.tick()?;
        Ok(serde_json::Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.tick()?;
        Ok(serde_json::Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visit_unit()
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        self.0.tick()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(JsonSeed(&mut *self.0))? {
            items.push(item);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        self.0.tick()?;
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(JsonSeed(&mut *self.0))?;
            object.insert(key, value);
        }
        Ok(serde_json::Value::Object(object))
    }
}

/// Walk `raw` as YAML without building it, failing once its expanded size
/// passes [`MAX_YAML_NODES`] values or [`PARSE_OUTPUT_FACTOR`] times
/// `limits.input_cap` bytes of text. Building the value replays every alias,
/// so this runs first to keep that bounded.
fn check_yaml_size(raw: &str, limits: &ParseLimits) -> Result<(), SourceError> {
    let mut count = YamlCount {
        stop: Stop::new(limits.deadline),
        nodes: 0,
        bytes: 0,
        max_bytes: limits.max_output_bytes(),
    };
    match yaml_serde::Deserializer::from_str(raw).deserialize_any(CountSeed(&mut count)) {
        Ok(()) => Ok(()),
        Err(e) => match count.stop.error {
            Some(err) => Err(err),
            None => Err(SourceError {
                source_id: String::new(),
                kind: SourceErrorKind::Parse(format!("invalid YAML: {e}")),
            }),
        },
    }
}

struct YamlCount {
    stop: Stop,
    nodes: usize,
    bytes: usize,
    max_bytes: usize,
}

impl YamlCount {
    fn node<E: de::Error>(&mut self, text: usize) -> Result<(), E> {
        self.stop.tick()?;
        self.nodes += 1;
        self.bytes = self.bytes.saturating_add(text);
        if self.nodes > MAX_YAML_NODES {
            return Err(self.stop.fail(resource_limit(format!(
                "YAML expands to more than {MAX_YAML_NODES} values"
            ))));
        }
        if self.bytes > self.max_bytes {
            return Err(self.stop.fail(resource_limit(format!(
                "YAML expands to more than {} bytes of text",
                self.max_bytes
            ))));
        }
        Ok(())
    }
}

/// Counts the values and text of a YAML document, and what each alias in it
/// repeats, without keeping any of it.
struct CountSeed<'a>(&'a mut YamlCount);

impl<'de> DeserializeSeed<'de> for CountSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for CountSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        self.0.node(v.len())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.0.node(0)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.0.node(0)?;
        while seq.next_element_seed(CountSeed(&mut *self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.0.node(0)?;
        while map.next_key_seed(CountSeed(&mut *self.0))?.is_some() {
            map.next_value_seed(CountSeed(&mut *self.0))?;
        }
        Ok(())
    }

    fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        use de::VariantAccess;
        let (de::IgnoredAny, variant) = data.variant()?;
        variant.newtype_variant_seed(self)
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse_probe::with_no_parse_time;
    use super::super::test_payloads::{
        WIDE_CSV_ROWS, is_csv_output_limit, is_yaml_node_limit, wide_csv, yaml_alias_bomb,
    };
    use super::*;

    fn passed() -> ParseLimits {
        ParseLimits::new(MAX_SOURCE_RESPONSE_BYTES, Some(Instant::now()))
    }

    fn write(dir: &tempfile::TempDir, text: &str) -> std::path::PathBuf {
        let path = dir.path().join("payload");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[tokio::test]
    async fn long_headers_many_rows_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir, &wide_csv(WIDE_CSV_ROWS));
        let err = resolve_file(&path, DataFormat::Csv, None)
            .await
            .expect_err("the rows repeat more names than the cap allows");
        assert!(is_csv_output_limit(&err), "{err}");
    }

    #[tokio::test]
    async fn yaml_alias_bomb_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir, &yaml_alias_bomb());
        let err = resolve_file(&path, DataFormat::Yaml, None)
            .await
            .expect_err("the aliases expand past the value limit");
        assert!(is_yaml_node_limit(&err), "{err}");
    }

    #[tokio::test]
    async fn timed_parse_stops() {
        let dir = tempfile::tempdir().unwrap();
        for (format, text) in [
            (DataFormat::Csv, wide_csv(10)),
            (DataFormat::Json, r#"{"a":[1,2,3]}"#.to_owned()),
            (DataFormat::Yaml, "a: [1, 2, 3]\n".to_owned()),
            (DataFormat::Lines, "a\nb\n".to_owned()),
        ] {
            let path = write(&dir, &text);
            let (result, finished) = with_no_parse_time(resolve_file(&path, format, None)).await;
            let err = result.expect_err("no time to parse");
            assert!(
                matches!(err.kind, SourceErrorKind::Timeout),
                "{format:?}: {err}"
            );
            assert!(
                finished,
                "{format:?}: the parse returned before the resolve did"
            );
        }
    }

    #[test]
    fn each_format_stops_at_a_passed_deadline() {
        for (format, text) in [
            (DataFormat::Csv, "a\n1\n"),
            (DataFormat::Json, "[1]"),
            (DataFormat::Yaml, "[1]"),
            (DataFormat::Lines, "a\n"),
        ] {
            let err = parse_data_with(text, format, &passed()).expect_err("deadline passed");
            assert!(
                matches!(err.kind, SourceErrorKind::Timeout),
                "{format:?}: {err}"
            );
        }
    }

    #[test]
    fn csv_shape_limits() {
        let columns = vec!["c"; MAX_CSV_COLUMNS + 1].join(",");
        let err = parse_data(&format!("{columns}\n"), DataFormat::Csv).unwrap_err();
        assert!(
            matches!(&err.kind, SourceErrorKind::ResourceLimit(m) if m == "CSV has 257 columns, over the 256 column limit"),
            "{err}"
        );

        let long = "n".repeat(MAX_CSV_HEADER_BYTES + 1);
        let err = parse_data(&format!("a,{long}\n"), DataFormat::Csv).unwrap_err();
        assert!(
            matches!(&err.kind, SourceErrorKind::ResourceLimit(m) if m == "CSV column 2 name is 257 bytes, over the 256 byte limit"),
            "{err}"
        );

        let rows = format!("a\n{}", "1\n".repeat(MAX_CSV_ROWS));
        let parsed = parse_data(&rows, DataFormat::Csv).expect("exactly the row limit");
        assert_eq!(parsed.as_array().map(Vec::len), Some(MAX_CSV_ROWS));
        let err = parse_data(&format!("{rows}1\n"), DataFormat::Csv).unwrap_err();
        assert!(
            matches!(&err.kind, SourceErrorKind::ResourceLimit(m) if m == "CSV has more than 100000 rows"),
            "{err}"
        );

        let at_cap = wide_csv(WIDE_CSV_ROWS);
        let limits = ParseLimits::new(64 * 1024 * 1024, None);
        assert!(parse_data_with(&at_cap, DataFormat::Csv, &limits).is_ok());
    }

    #[test]
    fn yaml_text_repeated_by_aliases_is_bounded() {
        let text = format!(
            "a: &a \"{}\"\nb: [{}]\n",
            "x".repeat(100_000),
            vec!["*a"; 200].join(",")
        );
        let limits = ParseLimits::new(1024 * 1024, None);
        let err = parse_data_with(&text, DataFormat::Yaml, &limits).unwrap_err();
        assert!(
            matches!(&err.kind, SourceErrorKind::ResourceLimit(m) if m == "YAML expands to more than 4194304 bytes of text"),
            "{err}"
        );
        let limits = ParseLimits::new(8 * 1024 * 1024, None);
        let parsed = parse_data_with(&text, DataFormat::Yaml, &limits).expect("within 32 MiB");
        assert_eq!(parsed["b"].as_array().map(Vec::len), Some(200));
    }

    #[test]
    fn yaml_within_the_limits_parses_as_before() {
        let text = "base: &base {a: 1, b: [x, y]}\nuse: *base\ntagged: !custom 5\nbig: 340282366920938463463374607431768211455\n1: one\n";
        let limited = parse_data(text, DataFormat::Yaml);
        let direct = yaml_serde::from_str::<yaml_serde::Value>(text)
            .map(|yaml| super::super::yaml_value_to_json(&yaml));
        match (limited, direct) {
            (Ok(limited), Ok(direct)) => assert_eq!(limited, direct),
            (Err(limited), Err(direct)) => {
                assert!(
                    matches!(limited.kind, SourceErrorKind::Parse(_)),
                    "{limited}: {direct}"
                )
            }
            (limited, direct) => panic!("{limited:?} vs {direct:?}"),
        }
        let parsed =
            parse_data("base: &base {a: 1}\nuse: *base\n1: one\n", DataFormat::Yaml).unwrap();
        assert_eq!(parsed["use"], serde_json::json!({"a": 1}));
        assert_eq!(parsed["Number(1)"], "one");
        for text in ["a: [", "a: 1\n---\nb: 2\n"] {
            assert!(
                matches!(
                    parse_data(text, DataFormat::Yaml).unwrap_err().kind,
                    SourceErrorKind::Parse(_)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn json_parses_as_serde_json_does() {
        for text in [
            r#"{"a": [1, -2, 3.5, 1e300, 18446744073709551615, 18446744073709551616, "s", null, true], "a": {"b": {}}, "c": []}"#,
            r#""plain""#,
            "  [ ]  ",
            r#"{"z": 1, "a": 2}"#,
        ] {
            let expected: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                parse_data(text, DataFormat::Json).unwrap(),
                expected,
                "{text}"
            );
        }
        for text in ["[1] x", "{", "", "[1,]", "1e400"] {
            let err = parse_data(text, DataFormat::Json).unwrap_err();
            assert!(
                matches!(&err.kind, SourceErrorKind::Parse(m) if m.starts_with("invalid JSON")),
                "{text}: {err}"
            );
        }
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(serde_json::from_str::<serde_json::Value>(&deep).is_err());
        assert!(parse_data(&deep, DataFormat::Json).is_err());
    }
}
