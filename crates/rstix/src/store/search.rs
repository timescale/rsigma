//! Full-text search helpers for store queries.

use std::borrow::Cow;

use crate::core::{QueryableStixObject, StixTimestamp};
use crate::model::ScoObject;
use crate::model::common::ExternalReference;
use crate::model::meta::MetaObject;
use crate::model::sdo::SdoObject;
use crate::model::stix_object::StixObject;

use super::error::StoreError;
use super::{StixQuery, TextMatch};

/// Steps one store query may take before it fails with [`StoreError::Budget`]:
/// one per stored object it checks and one per 64 bytes of indexed text it
/// compares with the search text.
pub const MAX_QUERY_STEPS: u64 = 10_000_000;

/// Bytes of indexed text compared per query step.
const QUERY_SCAN_BYTES_PER_STEP: usize = 64;

/// Bytes of compared text gathered before the step count is checked.
const QUERY_METER_BYTES: usize = 4096;

/// Separates the searchable values inside a search blob.
const FIELD_SEPARATOR: char = '\u{1f}';

#[cfg(test)]
thread_local! {
    /// Blob bytes the token matcher visited on this thread.
    static TOKEN_SCAN_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Step counter for one store query.
pub(crate) struct QueryMeter {
    used: u64,
    limit: u64,
    pending: usize,
}

impl QueryMeter {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            used: 0,
            limit,
            pending: 0,
        }
    }

    fn spend(&mut self, steps: u64) -> Result<(), StoreError> {
        self.used = self.used.saturating_add(steps);
        if self.used > self.limit {
            return Err(StoreError::Budget { max: self.limit });
        }
        Ok(())
    }

    /// Charge one stored object checked against the query.
    pub(crate) fn object(&mut self) -> Result<(), StoreError> {
        self.spend(1)
    }

    /// Charge `bytes` of indexed text compared, checking the count once
    /// every [`QUERY_METER_BYTES`] bytes.
    fn scanned(&mut self, bytes: usize) -> Result<(), StoreError> {
        self.pending = self.pending.saturating_add(bytes);
        if self.pending >= QUERY_METER_BYTES {
            let whole = self.pending / QUERY_SCAN_BYTES_PER_STEP;
            self.pending %= QUERY_SCAN_BYTES_PER_STEP;
            self.spend(whole as u64)?;
        }
        Ok(())
    }
}

/// A query's search text, lowercased, with what its match mode needs
/// prepared once for every object.
pub(crate) struct Needle {
    text: String,
    mode: TextMatch,
    /// For [`TextMatch::Token`]: the length of the longest proper prefix of
    /// `text[..=i]` that is also its suffix, for each byte `i`.
    borders: Vec<usize>,
}

impl Needle {
    pub(crate) fn new(text: &str, mode: TextMatch) -> Self {
        let text = text.to_ascii_lowercase();
        let borders = if mode == TextMatch::Token {
            borders(text.as_bytes())
        } else {
            Vec::new()
        };
        Self {
            text,
            mode,
            borders,
        }
    }

    /// Whether a lowercase search blob matches, charging the bytes compared.
    pub(crate) fn matches(&self, blob: &str, meter: &mut QueryMeter) -> Result<bool, StoreError> {
        let needle = self.text.as_str();
        match self.mode {
            TextMatch::Substring => {
                meter.scanned(blob.len())?;
                Ok(blob.contains(needle))
            }
            TextMatch::Exact => {
                meter.scanned(blob.len())?;
                Ok(blob.split(FIELD_SEPARATOR).any(|field| field == needle))
            }
            TextMatch::Token => {
                if needle.is_empty() {
                    return Ok(true);
                }
                let Some(first) = blob.find(needle) else {
                    meter.scanned(blob.len())?;
                    return Ok(false);
                };
                let (found, scanned) =
                    token_match(blob.as_bytes(), needle.as_bytes(), &self.borders, first);
                meter.scanned(first.saturating_add(needle.len()).saturating_add(scanned))?;
                Ok(found)
            }
        }
    }
}

/// Border table of `needle` for [`token_match`].
fn borders(needle: &[u8]) -> Vec<usize> {
    let mut table = vec![0; needle.len()];
    let mut border = 0;
    for i in 1..needle.len() {
        while border > 0 && needle[i] != needle[border] {
            border = table[border - 1];
        }
        if needle[i] == needle[border] {
            border += 1;
        }
        table[i] = border;
    }
    table
}

/// Whether `needle` occurs in `blob` at or after `from` with a token
/// boundary on both sides, and how many blob bytes the search visited.
///
/// Every occurrence is visited, overlapping ones included, in one pass over
/// the blob: a failed boundary check continues from the needle's longest
/// border instead of restarting the search one character later.
fn token_match(blob: &[u8], needle: &[u8], borders: &[usize], from: usize) -> (bool, usize) {
    let mut matched = 0;
    for (offset, &byte) in blob[from..].iter().enumerate() {
        while matched > 0 && needle[matched] != byte {
            matched = borders[matched - 1];
        }
        if needle[matched] == byte {
            matched += 1;
        }
        if matched == needle.len() {
            let end = from + offset + 1;
            let start = end - needle.len();
            let open = start == 0 || !is_token_byte(blob[start - 1]);
            let close = end == blob.len() || !is_token_byte(blob[end]);
            if open && close {
                #[cfg(test)]
                TOKEN_SCAN_BYTES.with(|count| count.set(count.get() + offset + 1));
                return (true, offset + 1);
            }
            matched = borders[matched - 1];
        }
    }
    let scanned = blob.len() - from;
    #[cfg(test)]
    TOKEN_SCAN_BYTES.with(|count| count.set(count.get() + scanned));
    (false, scanned)
}

/// Build a lowercase searchable blob for `obj`.
pub(crate) fn object_search_text(obj: &StixObject) -> String {
    let mut parts = Vec::new();
    parts.push(obj.type_name().to_ascii_lowercase());
    parts.push(obj.id().as_str().to_ascii_lowercase());

    match obj {
        StixObject::Sdo(sdo) => push_sdo_search_parts(sdo, &mut parts),
        StixObject::Sro(sro) => {
            let common = sro.common_props();
            parts.extend(common.labels.iter().map(|label| label.to_ascii_lowercase()));
            push_external_reference_parts(&common.external_references, &mut parts);
        }
        StixObject::Sco(sco) => {
            if let Ok(value) = serde_json::to_value(sco) {
                push_json_strings(&value, &mut parts);
            }
        }
        StixObject::Meta(MetaObject::MarkingDefinition(marking)) => {
            if let Some(name) = &marking.name {
                parts.push(name.to_ascii_lowercase());
            }
        }
        StixObject::Meta(MetaObject::LanguageContent(content)) => {
            parts.extend(
                content
                    .common
                    .labels
                    .iter()
                    .map(|label| label.to_ascii_lowercase()),
            );
        }
        StixObject::Meta(MetaObject::ExtensionDefinition(ext)) => {
            parts.push(ext.name.to_ascii_lowercase());
            if let Some(description) = &ext.description {
                parts.push(description.to_ascii_lowercase());
            }
        }
        StixObject::Custom(custom) => push_json_strings(&custom.raw, &mut parts),
    }

    parts.join(&FIELD_SEPARATOR.to_string())
}

/// Search blob for an SCO from its already serialized wire JSON.
pub(crate) fn sco_search_text(sco: &ScoObject, wire: Option<&serde_json::Value>) -> String {
    let mut parts = vec![
        QueryableStixObject::type_name(sco).to_ascii_lowercase(),
        sco.id().as_str().to_ascii_lowercase(),
    ];
    if let Some(value) = wire {
        push_json_strings(value, &mut parts);
    }
    parts.join(&FIELD_SEPARATOR.to_string())
}

fn push_external_reference_parts(refs: &[ExternalReference], parts: &mut Vec<String>) {
    for reference in refs {
        parts.push(reference.source_name.to_ascii_lowercase());
        if let Some(external_id) = &reference.external_id {
            parts.push(external_id.to_ascii_lowercase());
        }
        if let Some(description) = &reference.description {
            parts.push(description.to_ascii_lowercase());
        }
        if let Some(url) = &reference.url {
            parts.push(url.to_ascii_lowercase());
        }
    }
}

fn push_sdo_search_parts(sdo: &SdoObject, parts: &mut Vec<String>) {
    let common = sdo.common_props();
    parts.extend(common.labels.iter().map(|label| label.to_ascii_lowercase()));
    push_external_reference_parts(&common.external_references, parts);
    match sdo {
        SdoObject::Indicator(indicator) => {
            if let Some(name) = &indicator.name {
                parts.push(name.to_ascii_lowercase());
            }
            parts.push(indicator.pattern.raw().to_ascii_lowercase());
        }
        SdoObject::Malware(malware) => {
            if let Some(name) = &malware.name {
                parts.push(name.to_ascii_lowercase());
            }
        }
        SdoObject::ThreatActor(actor) => {
            parts.push(actor.name.to_ascii_lowercase());
        }
        SdoObject::Identity(identity) => {
            parts.push(identity.name.to_ascii_lowercase());
        }
        SdoObject::Infrastructure(infra) => {
            parts.push(infra.name.to_ascii_lowercase());
        }
        SdoObject::Campaign(campaign) => {
            parts.push(campaign.name.to_ascii_lowercase());
        }
        SdoObject::AttackPattern(pattern) => {
            parts.push(pattern.name.to_ascii_lowercase());
        }
        SdoObject::CourseOfAction(coa) => {
            parts.push(coa.name.to_ascii_lowercase());
        }
        SdoObject::Vulnerability(vuln) => {
            parts.push(vuln.name.to_ascii_lowercase());
        }
        _ => {}
    }
}

fn push_json_strings(value: &serde_json::Value, parts: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => parts.push(text.to_ascii_lowercase()),
        serde_json::Value::Array(items) => {
            for item in items {
                push_json_strings(item, parts);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                if matches!(
                    key.as_str(),
                    "name" | "description" | "pattern" | "labels" | "value"
                ) {
                    push_json_strings(item, parts);
                }
            }
        }
        _ => {}
    }
}

/// A stored object borrowed for filtering, without cloning it into a
/// [`StixObject`].
#[derive(Clone, Copy)]
pub(crate) enum StoredRef<'a> {
    Object(&'a StixObject),
    Sco(&'a ScoObject),
}

impl<'a> StoredRef<'a> {
    pub(crate) fn type_name(self) -> &'a str {
        match self {
            Self::Object(obj) => obj.type_name(),
            Self::Sco(sco) => QueryableStixObject::type_name(sco),
        }
    }

    fn modified(self) -> Option<&'a StixTimestamp> {
        match self {
            Self::Object(obj) => QueryableStixObject::modified(obj),
            Self::Sco(sco) => QueryableStixObject::modified(sco),
        }
    }

    fn has_any_label(self, wanted: &[String]) -> bool {
        let labels: &[String] = match self {
            Self::Object(StixObject::Sdo(sdo)) => &sdo.common_props().labels,
            Self::Object(StixObject::Sro(sro)) => &sro.common_props().labels,
            Self::Object(StixObject::Meta(MetaObject::LanguageContent(content))) => {
                &content.common.labels
            }
            Self::Object(StixObject::Meta(MetaObject::ExtensionDefinition(ext))) => {
                &ext.common.labels
            }
            Self::Object(StixObject::Custom(custom)) => {
                return custom
                    .raw
                    .get("labels")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|items| {
                        items
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .any(|label| wanted.iter().any(|w| w == label))
                    });
            }
            _ => &[],
        };
        wanted.iter().any(|label| labels.contains(label))
    }

    pub(crate) fn to_object(self) -> StixObject {
        match self {
            Self::Object(obj) => obj.clone(),
            Self::Sco(sco) => StixObject::Sco(sco.clone()),
        }
    }
}

/// Whether `obj` passes every filter of `q` except `id_filter`. `needle` is
/// built from `q.text_search`; `search_text` yields the object's blob and is
/// only called when there is a needle.
pub(crate) fn query_matches<'t>(
    q: &StixQuery,
    needle: Option<&Needle>,
    obj: StoredRef<'_>,
    search_text: impl FnOnce() -> Cow<'t, str>,
    meter: &mut QueryMeter,
) -> Result<bool, StoreError> {
    meter.object()?;
    if let Some(types) = &q.type_filter {
        let kind = crate::core::StixObjectKind::from_type_str(obj.type_name());
        if !kind.is_some_and(|k| types.contains(&k)) {
            return Ok(false);
        }
    }
    if let Some(since) = &q.modified_after {
        match obj.modified() {
            Some(modified) if modified >= since => {}
            _ => return Ok(false),
        }
    }
    if let Some(labels) = &q.labels_include
        && !obj.has_any_label(labels)
    {
        return Ok(false);
    }
    if let Some(needle) = needle {
        return needle.matches(&search_text(), meter);
    }
    Ok(true)
}

/// Bytes that continue a token: ASCII letters and digits, `_`, `-`, and every
/// byte of a non-ASCII character.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || !byte.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(fields: &[&str]) -> String {
        fields.join(&FIELD_SEPARATOR.to_string())
    }

    fn text_matches(blob: &str, needle: &str, mode: TextMatch) -> bool {
        Needle::new(needle, mode)
            .matches(blob, &mut QueryMeter::new(u64::MAX))
            .expect("unlimited")
    }

    /// Token matching as a restarted search: try every occurrence in turn.
    fn token_reference(blob: &str, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        let bytes = blob.as_bytes();
        if needle.len() > bytes.len() {
            return false;
        }
        (0..=bytes.len() - needle.len()).any(|start| {
            let end = start + needle.len();
            &bytes[start..end] == needle.as_bytes()
                && (start == 0 || !is_token_byte(bytes[start - 1]))
                && (end == bytes.len() || !is_token_byte(bytes[end]))
        })
    }

    fn token_scan_bytes(blob: &str, needle: &str) -> (bool, usize) {
        TOKEN_SCAN_BYTES.with(|count| count.set(0));
        let found = text_matches(blob, needle, TextMatch::Token);
        (found, TOKEN_SCAN_BYTES.with(std::cell::Cell::get))
    }

    #[test]
    fn token_match_needs_a_boundary_on_both_sides() {
        let text = blob(&["indicator", "[ipv4-addr:value = '10.0.0.10']"]);
        assert!(text_matches(&text, "10.0.0.1", TextMatch::Substring));
        assert!(!text_matches(&text, "10.0.0.1", TextMatch::Token));
        assert!(text_matches(&text, "10.0.0.10", TextMatch::Token));
        assert!(text_matches(&text, "ipv4-addr", TextMatch::Token));
        assert!(!text_matches(&text, "ipv4", TextMatch::Token));
        assert!(text_matches(&text, "indicator", TextMatch::Token));

        let text = blob(&["evil.example", "notevil.example x-evil.example"]);
        assert!(text_matches(&text, "evil.example", TextMatch::Token));
        let text = blob(&["notevil.example", "x-evil.example", "caf\u{e9}evil.example"]);
        assert!(!text_matches(&text, "evil.example", TextMatch::Token));
        assert!(text_matches(&text, "x-evil.example", TextMatch::Token));
    }

    #[test]
    fn token_match_finds_a_later_overlapping_occurrence() {
        assert!(text_matches("a.a.a", "a.a", TextMatch::Token));
        assert!(text_matches("aa.a", "a.a", TextMatch::Substring));
        assert!(!text_matches("aa.a", "a.a", TextMatch::Token));
        assert!(text_matches("aa.a a.a", "a.a", TextMatch::Token));
        assert!(text_matches("aa.a.a", "a.a", TextMatch::Token));
        assert!(text_matches("xa.a.a", "a.a", TextMatch::Token));
        assert!(text_matches("aa.a.a.a", "a.a.a", TextMatch::Token));
        assert!(!text_matches("aa.a.aa", "a.a", TextMatch::Token));
        assert!(text_matches("xab.ab.ab", "ab.ab", TextMatch::Token));
    }

    #[test]
    fn token_match_agrees_with_trying_every_occurrence() {
        let alphabet = ['a', '.', 'b'];
        let words = |max: usize| {
            let mut all = vec![String::new()];
            let mut frontier = all.clone();
            for _ in 0..max {
                frontier = frontier
                    .iter()
                    .flat_map(|word| {
                        alphabet.iter().map(move |c| {
                            let mut next = word.clone();
                            next.push(*c);
                            next
                        })
                    })
                    .collect();
                all.extend(frontier.iter().cloned());
            }
            all
        };
        let blobs = words(7);
        for needle in words(4) {
            for blob in &blobs {
                assert_eq!(
                    text_matches(blob, &needle, TextMatch::Token),
                    token_reference(blob, &needle),
                    "blob {blob:?} needle {needle:?}"
                );
            }
        }
    }

    #[test]
    fn token_scan_is_linear_in_the_blob() {
        let mut previous = 0;
        for len in [10_000usize, 20_000, 40_000] {
            let blob = "a".repeat(len);
            let (found, visited) = token_scan_bytes(&blob, &"a".repeat(len / 2));
            assert!(!found, "every occurrence touches another `a`");
            assert!(visited <= len, "{visited} bytes visited for {len}");
            if previous > 0 {
                assert!(visited <= 2 * previous + 2, "{visited} after {previous}");
            }
            previous = visited;

            let mut meter = QueryMeter::new(u64::MAX);
            Needle::new(&"a".repeat(len / 2), TextMatch::Token)
                .matches(&blob, &mut meter)
                .expect("unlimited");
            assert!(meter.used <= (2 * len / QUERY_SCAN_BYTES_PER_STEP) as u64 + 1);
        }
    }

    #[test]
    fn meter_fails_past_the_limit_and_checks_every_few_kilobytes() {
        let blob = "x".repeat(QUERY_METER_BYTES - 1);
        let mut meter = QueryMeter::new(1);
        let needle = Needle::new("absent", TextMatch::Substring);
        assert_eq!(needle.matches(&blob, &mut meter), Ok(false));
        assert_eq!(
            needle.matches(&blob, &mut meter),
            Err(StoreError::Budget { max: 1 })
        );
    }

    #[test]
    fn exact_match_compares_whole_fields() {
        let text = blob(&["indicator", "bad.example", "line one\nline two"]);
        assert!(text_matches(&text, "bad.example", TextMatch::Exact));
        assert!(!text_matches(&text, "bad", TextMatch::Exact));
        assert!(text_matches(&text, "line one\nline two", TextMatch::Exact));
        assert!(!text_matches(&text, "line one", TextMatch::Exact));
    }
}
