//! Decoding: a nesting pre-scan, the envelope check, and strict decoding.
//!
//! A document is untrusted input, so decoding bounds nesting before serde sees
//! it, rejects unknown keys, and decodes on a grown stack with serde's
//! recursion limit disabled. The HIR depth guard still applies.

use std::collections::HashSet;
use std::ops::Range;

use serde::Deserialize;

use super::{
    DocumentError, Envelope, IrDocument, MAX_DOCUMENT_NESTING, canonical_json, check_envelope,
    strip_bom,
};
use crate::cache::DECODE_STACK_SIZE;

/// Decode exactly one document. Trailing non-whitespace is an error.
pub fn decode_document_json(text: &str) -> Result<IrDocument, DocumentError> {
    let text = strip_bom(text);
    prescan_nesting(text)?;
    let envelope = parse_envelope(text)?;
    check_envelope(&envelope)?;
    decode_strict(text)
}

/// Decode one or more concatenated documents and merge them.
///
/// Rules come first, then correlations, each in order of first appearance.
/// Later entries whose canonical JSON equals an earlier one are dropped.
/// `$schema` and `producer` are the first document's.
pub fn decode_document_stream(text: &str) -> Result<IrDocument, DocumentError> {
    let text = strip_bom(text);
    prescan_nesting(text)?;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    deserializer.disable_recursion_limit();
    let mut stream = deserializer.into_iter::<Envelope>();

    let mut documents = Vec::new();
    let mut start = 0usize;
    let mut first_schema = None;
    let mut first_producer = None;
    while let Some(item) = stream.next() {
        let envelope = item.map_err(DocumentError::Json)?;
        let end = stream.byte_offset().min(text.len());
        check_envelope(&envelope)?;
        if documents.is_empty() {
            first_schema = envelope.schema;
            first_producer = envelope.producer;
        }
        documents.push(decode_range(text, start..end)?);
        start = end;
    }
    if documents.is_empty() {
        return Err(DocumentError::Empty);
    }

    let mut merged = IrDocument::new(Vec::new(), Vec::new(), first_producer);
    merged.schema = first_schema;
    stacker::grow(DECODE_STACK_SIZE, move || {
        let mut seen = HashSet::new();
        let mut correlations = Vec::new();
        for document in documents {
            for rule in document.rules {
                if seen.insert(canonical_json(&rule)?) {
                    merged.rules.push(rule);
                }
            }
            correlations.push(document.correlations);
        }
        for correlation in correlations.into_iter().flatten() {
            if seen.insert(canonical_json(&correlation)?) {
                merged.correlations.push(correlation);
            }
        }
        Ok(merged)
    })
}

/// Decode the document at `range` of `text`.
///
/// A JSON error is reported at its position in `text`, not in the slice: the
/// failing slice is decoded again behind a prefix of blanks that keeps every
/// line break and byte column of the text before it.
fn decode_range(text: &str, range: Range<usize>) -> Result<IrDocument, DocumentError> {
    match decode_strict(&text[range.clone()]) {
        Err(DocumentError::Json(error)) if range.start > 0 => {
            let mut padded: String = text[..range.start]
                .bytes()
                .map(|byte| if byte == b'\n' { '\n' } else { ' ' })
                .collect();
            padded.push_str(&text[range]);
            match decode_strict(&padded) {
                Err(located @ DocumentError::Json(_)) => Err(located),
                _ => Err(DocumentError::Json(error)),
            }
        }
        other => other,
    }
}

/// Return the pointer and byte range of every element of the first document's
/// top-level `rules` and `correlations` arrays.
///
/// Ranges are offsets into `text` as given, a leading byte order mark
/// included. Never fails: it returns what it found before any malformed byte.
pub fn document_entry_ranges(text: &str) -> Vec<(String, Range<usize>)> {
    let stripped = strip_bom(text);
    let offset = text.len() - stripped.len();
    let mut ranges = entry_ranges(stripped);
    for (_, range) in &mut ranges {
        *range = range.start + offset..range.end + offset;
    }
    ranges
}

fn entry_ranges(text: &str) -> Vec<(String, Range<usize>)> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut index = skip_ws(bytes, 0);
    if bytes.get(index) != Some(&b'{') {
        return ranges;
    }
    index += 1;
    loop {
        index = skip_ws(bytes, index);
        match bytes.get(index) {
            Some(b'}') | None => break,
            Some(b'"') => {
                let Some((key, next)) = parse_string_key(bytes, index) else {
                    break;
                };
                index = skip_ws(bytes, next);
                if bytes.get(index) != Some(&b':') {
                    break;
                }
                index = skip_ws(bytes, index + 1);
                if (key == "rules" || key == "correlations") && bytes.get(index) == Some(&b'[') {
                    let (found, next) = scan_array(bytes, index, &format!("/{key}"));
                    ranges.extend(found);
                    index = next;
                } else {
                    index = skip_value(bytes, index);
                }
                index = skip_ws(bytes, index);
                if bytes.get(index) == Some(&b',') {
                    index += 1;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    ranges
}

fn parse_envelope(text: &str) -> Result<Envelope, DocumentError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    deserializer.disable_recursion_limit();
    let envelope = stacker::grow(DECODE_STACK_SIZE, || {
        <Envelope as Deserialize>::deserialize(&mut deserializer)
    })
    .map_err(DocumentError::Json)?;
    deserializer.end().map_err(DocumentError::Json)?;
    Ok(envelope)
}

fn decode_strict(text: &str) -> Result<IrDocument, DocumentError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    deserializer.disable_recursion_limit();
    let mut ignored: Vec<String> = Vec::new();
    let (document, end) = stacker::grow(DECODE_STACK_SIZE, || {
        let document: Result<IrDocument, serde_json::Error> =
            serde_ignored::deserialize(&mut deserializer, |path| {
                ignored.push(path.to_string());
            });
        let end = deserializer.end();
        (document, end)
    });
    if let Some(path) = ignored.into_iter().next() {
        return Err(DocumentError::UnknownKey { path });
    }
    let document = document.map_err(DocumentError::Json)?;
    end.map_err(DocumentError::Json)?;
    Ok(document)
}

/// Reject nesting past [`MAX_DOCUMENT_NESTING`] before serde sees the text.
fn prescan_nesting(text: &str) -> Result<(), DocumentError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_DOCUMENT_NESTING {
                    return Err(DocumentError::TooDeep {
                        limit: MAX_DOCUMENT_NESTING,
                    });
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn skip_ws(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\r' | b'\n') {
        index += 1;
    }
    index
}

/// Parse a string key at `index` (which must be `"`), returning its raw inner
/// text and the index after the closing quote.
fn parse_string_key(bytes: &[u8], index: usize) -> Option<(String, usize)> {
    let end = skip_string(bytes, index)?;
    let raw = std::str::from_utf8(&bytes[index + 1..end - 1]).ok()?;
    Some((raw.to_string(), end))
}

/// Skip a JSON string starting at `index`, returning the index after the
/// closing quote.
fn skip_string(bytes: &[u8], index: usize) -> Option<usize> {
    let mut cursor = index + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => cursor += 2,
            b'"' => return Some(cursor + 1),
            _ => cursor += 1,
        }
    }
    None
}

/// Skip one JSON value starting at `index`.
fn skip_value(bytes: &[u8], index: usize) -> usize {
    let index = skip_ws(bytes, index);
    match bytes.get(index) {
        Some(b'"') => skip_string(bytes, index).unwrap_or(bytes.len()),
        Some(b'{') | Some(b'[') => skip_container(bytes, index),
        Some(_) => {
            let mut cursor = index;
            while cursor < bytes.len()
                && !matches!(
                    bytes[cursor],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                )
            {
                cursor += 1;
            }
            cursor
        }
        None => index,
    }
}

/// Skip an object or array starting at `index`.
fn skip_container(bytes: &[u8], index: usize) -> usize {
    let mut cursor = index + 1;
    let mut depth = 1usize;
    while cursor < bytes.len() && depth > 0 {
        match bytes[cursor] {
            b'"' => cursor = skip_string(bytes, cursor).unwrap_or(bytes.len()),
            b'{' | b'[' => {
                depth += 1;
                cursor += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    cursor
}

fn scan_array(bytes: &[u8], index: usize, pointer: &str) -> (Vec<(String, Range<usize>)>, usize) {
    let mut ranges = Vec::new();
    let mut cursor = index + 1;
    let mut element = 0usize;
    loop {
        cursor = skip_ws(bytes, cursor);
        match bytes.get(cursor) {
            Some(b']') => return (ranges, cursor + 1),
            None => return (ranges, cursor),
            _ => {
                let start = cursor;
                let end = skip_value(bytes, cursor);
                if end <= start {
                    return (ranges, cursor);
                }
                ranges.push((format!("{pointer}/{element}"), start..end));
                element += 1;
                cursor = skip_ws(bytes, end);
                if bytes.get(cursor) == Some(&b',') {
                    cursor += 1;
                } else {
                    return (ranges, cursor);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IrDocument, LowerOptions, lower_rule};
    use rsigma_parser::parse_sigma_yaml;
    use serde_json::{Value, json};

    fn rule(title: &str) -> crate::IrRule {
        let yaml = format!(
            "title: {title}\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n"
        );
        let collection = parse_sigma_yaml(&yaml).unwrap();
        lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap()
    }

    fn document(rules: Vec<crate::IrRule>) -> IrDocument {
        IrDocument::new(rules, Vec::new(), Some("test".into()))
    }

    #[test]
    fn round_trips_through_json() {
        let doc = document(vec![rule("Round trip")]);
        let text = super::super::encode_document_json(&doc, false).unwrap();
        assert_eq!(decode_document_json(&text).unwrap(), doc);
        let pretty = super::super::encode_document_json(&doc, true).unwrap();
        assert_eq!(decode_document_json(&pretty).unwrap(), doc);
    }

    #[test]
    fn keys_are_sorted() {
        let yaml = "title: Sorted\nlogsource:\n    product: windows\ndetection:\n    detection_b:\n        EventID: 2\n    detection_a:\n        EventID: 1\n    condition: detection_a\n";
        let collection = parse_sigma_yaml(yaml).unwrap();
        let doc = document(vec![
            lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap(),
        ]);
        let text = super::super::encode_document_json(&doc, false).unwrap();
        let a = text.find("\"detection_a\"").unwrap();
        let b = text.find("\"detection_b\"").unwrap();
        assert!(a < b, "{text}");
        let correlations = text.find("\"correlations\"").unwrap();
        let format = text.find("\"format\"").unwrap();
        let version = text.find("\"ir_schema_version\"").unwrap();
        let producer = text.find("\"producer\"").unwrap();
        let rules = text.find("\"rules\"").unwrap();
        assert!(
            correlations < format && format < version && version < producer && producer < rules,
            "{text}"
        );
    }

    #[test]
    fn schema_key_round_trips_and_sorts_first() {
        let mut doc = document(vec![rule("Schema")]);
        doc.schema = Some("https://example.test/ir.schema.json".into());
        let text = super::super::encode_document_json(&doc, false).unwrap();
        assert!(text.starts_with("{\"$schema\":"), "{text}");
        assert_eq!(decode_document_json(&text).unwrap(), doc);
    }

    #[test]
    fn rejects_wrong_format() {
        let mut doc = document(vec![]);
        doc.format = "something-else".into();
        let text = super::super::encode_document_json(&doc, false).unwrap();
        let error = decode_document_json(&text).unwrap_err();
        assert!(matches!(error, DocumentError::Format { .. }), "{error}");
        assert!(
            error.to_string().contains("expected format \"rsigma-ir\""),
            "{error}"
        );
    }

    #[test]
    fn rejects_schema_mismatch_before_hir_errors() {
        let text = r#"{"format":"rsigma-ir","ir_schema_version":3,"producer":"old","rules":[{"nonsense":true}]}"#;
        let error = decode_document_json(text).unwrap_err();
        assert!(
            matches!(error, DocumentError::SchemaMismatch { .. }),
            "{error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("IR schema version 3 is not supported"),
            "{message}"
        );
        assert!(
            message.contains("The document was written by old"),
            "{message}"
        );
    }

    #[test]
    fn rejects_unknown_envelope_field() {
        let mut value: Value = serde_json::from_str(
            &super::super::encode_document_json(&document(vec![]), false).unwrap(),
        )
        .unwrap();
        value["extra"] = json!(1);
        let error = decode_document_json(&value.to_string()).unwrap_err();
        assert!(matches!(error, DocumentError::Json(_)), "{error}");
        assert!(error.to_string().contains("unknown field"), "{error}");
    }

    #[test]
    fn rejects_unknown_nested_key() {
        let text =
            super::super::encode_document_json(&document(vec![rule("Nested")]), false).unwrap();
        let text = text.replacen("\"matcher\":", "\"matchr\":", 1);
        let error = decode_document_json(&text).unwrap_err();
        assert!(matches!(error, DocumentError::UnknownKey { .. }), "{error}");
        assert!(error.to_string().contains("matchr"), "{error}");
    }

    #[test]
    fn accepts_unknown_logsource_keys() {
        let text =
            super::super::encode_document_json(&document(vec![rule("Logsource")]), false).unwrap();
        let text = text.replacen("\"logsource\":{", "\"logsource\":{\"custom_key\":\"x\",", 1);
        let doc = decode_document_json(&text).unwrap();
        assert_eq!(doc.rules.len(), 1);
    }

    #[test]
    fn rejects_trailing_document_in_single_decode() {
        let one = super::super::encode_document_json(&document(vec![rule("One")]), false).unwrap();
        let two = super::super::encode_document_json(&document(vec![rule("Two")]), false).unwrap();
        let error = decode_document_json(&format!("{one}\n{two}")).unwrap_err();
        assert!(matches!(error, DocumentError::Json(_)), "{error}");
        assert!(error.to_string().contains("trailing characters"), "{error}");
    }

    #[test]
    fn stream_merges_and_deduplicates() {
        let one =
            super::super::encode_document_json(&document(vec![rule("Shared")]), false).unwrap();
        let two = super::super::encode_document_json(
            &document(vec![rule("Shared"), rule("Other")]),
            false,
        )
        .unwrap();
        let merged = decode_document_stream(&format!("{one}\n{two}")).unwrap();
        assert_eq!(merged.rules.len(), 2);
        let titles: Vec<&str> = merged
            .rules
            .iter()
            .map(|r| r.metadata.title.as_str())
            .collect();
        assert_eq!(titles, ["Shared", "Other"]);
    }

    #[test]
    fn stream_rejects_empty_input() {
        let error = decode_document_stream("  \n ").unwrap_err();
        assert!(matches!(error, DocumentError::Empty), "{error}");
    }

    #[test]
    fn strips_byte_order_mark() {
        let text = super::super::encode_document_json(&document(vec![rule("BOM")]), false).unwrap();
        let doc = decode_document_json(&format!("\u{FEFF}{text}")).unwrap();
        assert_eq!(doc.rules[0].metadata.title, "BOM");
    }

    #[test]
    fn prescan_ignores_brackets_in_strings() {
        let text = format!("{{\"a\": \"{}\"}}", "[".repeat(MAX_DOCUMENT_NESTING + 10));
        assert!(prescan_nesting(&text).is_ok());
    }

    #[test]
    fn prescan_rejects_deep_nesting() {
        let text = "[".repeat(MAX_DOCUMENT_NESTING + 1);
        let error = prescan_nesting(&text).unwrap_err();
        assert!(matches!(error, DocumentError::TooDeep { .. }), "{error}");
        assert!(error.to_string().contains("nests deeper than"), "{error}");
    }

    #[test]
    fn entry_ranges_cover_each_rule() {
        let text = super::super::encode_document_json(
            &document(vec![rule("First"), rule("Second")]),
            true,
        )
        .unwrap();
        let ranges = document_entry_ranges(&text);
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].0, "/rules/0");
        assert_eq!(ranges[1].0, "/rules/1");
        for (_, range) in &ranges {
            assert!(range.end <= text.len());
            let slice = &text[range.clone()];
            assert!(slice.starts_with('{'), "{slice}");
            serde_json::from_str::<Value>(slice).unwrap();
        }
    }

    #[test]
    fn entry_ranges_count_the_byte_order_mark() {
        let text = "\u{FEFF}{\"rules\":[1,\"é\",2]}";
        let ranges = document_entry_ranges(text);
        let slices: Vec<&str> = ranges
            .iter()
            .map(|(_, range)| {
                assert!(text.is_char_boundary(range.start) && text.is_char_boundary(range.end));
                &text[range.clone()]
            })
            .collect();
        assert_eq!(slices, ["1", "\"é\"", "2"]);
    }

    #[test]
    fn stream_errors_report_their_position_in_the_stream() {
        let one = super::super::encode_document_json(&document(vec![rule("One")]), true).unwrap();
        let two = super::super::encode_document_json(&document(vec![rule("Two")]), true).unwrap();
        let broken = two.replacen("\"Two\"", "2", 1);
        let text = format!("{one}\n{broken}");
        let error = decode_document_stream(&text).unwrap_err();
        let DocumentError::Json(error) = error else {
            panic!("expected a JSON error: {error}");
        };
        assert!(error.to_string().contains("invalid type"), "{error}");
        let offset = one.len() + 1 + broken.find(": 2").unwrap() + ": ".len();
        let line = text[..offset].matches('\n').count() + 1;
        let column = offset - text[..offset].rfind('\n').map_or(0, |at| at + 1) + 1;
        assert_eq!((error.line(), error.column()), (line, column), "{error}");
    }

    #[test]
    fn stream_rejects_version_mismatch_in_a_later_document() {
        let one = super::super::encode_document_json(&document(vec![rule("One")]), false).unwrap();
        let mut two = document(vec![rule("Two")]);
        two.ir_schema_version += 1;
        let two = super::super::encode_document_json(&two, false).unwrap();
        let error = decode_document_stream(&format!("{one}\n{two}")).unwrap_err();
        assert!(
            matches!(error, DocumentError::SchemaMismatch { .. }),
            "{error}"
        );
    }

    #[test]
    fn stream_rejects_trailing_garbage() {
        let one = super::super::encode_document_json(&document(vec![rule("One")]), false).unwrap();
        let error = decode_document_stream(&format!("{one}\nnot json")).unwrap_err();
        assert!(matches!(error, DocumentError::Json(_)), "{error}");
    }

    #[test]
    fn rejects_array_form_documents() {
        let array = r#"[null,"rsigma-ir",4,null]"#;
        let error = decode_document_json(array).unwrap_err();
        assert!(matches!(error, DocumentError::Json(_)), "{error}");
        assert!(
            error.to_string().contains("an IR document object"),
            "{error}"
        );
        let one = super::super::encode_document_json(&document(vec![]), false).unwrap();
        let error = decode_document_stream(&format!("{one}\n{array}")).unwrap_err();
        assert!(matches!(error, DocumentError::Json(_)), "{error}");
    }

    #[test]
    fn public_decode_rejects_deep_nesting() {
        let text = format!(
            "{{\"format\":\"rsigma-ir\",\"ir_schema_version\":4,\"x\":{}",
            "[".repeat(MAX_DOCUMENT_NESTING)
        );
        let error = decode_document_json(&text).unwrap_err();
        assert!(matches!(error, DocumentError::TooDeep { .. }), "{error}");
        let error = decode_document_stream(&text).unwrap_err();
        assert!(matches!(error, DocumentError::TooDeep { .. }), "{error}");
    }

    fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    /// A document whose rule nests [`crate::hir::MAX_HIR_DEPTH`] levels of
    /// `Conditional`, the HIR shape that takes the most JSON containers per
    /// level, and whose custom attribute nests nearly to the document limit.
    fn deepest_document() -> IrDocument {
        use crate::hir::{IrCondition, IrDetection, MAX_HIR_DEPTH};
        let mut detection = IrDetection::AllOf(Vec::new());
        for _ in 1..MAX_HIR_DEPTH {
            detection = IrDetection::Conditional {
                named: [("x".to_string(), detection)].into(),
                condition: IrCondition::Detection("x".into()),
            };
        }
        let mut deep = rule("Deep");
        deep.detections.insert("selection".into(), detection);
        let mut attribute = Value::Null;
        for _ in 0..MAX_DOCUMENT_NESTING - 8 {
            attribute = json!({ "b": attribute, "a": [] });
        }
        deep.metadata
            .custom_attributes
            .insert("deep".into(), attribute);
        document(vec![deep.clone(), deep])
    }

    #[test]
    fn deepest_document_decodes_formats_and_encodes_on_a_small_stack() {
        let text = super::super::encode_document_json(&deepest_document(), false).unwrap();
        let stream = format!("{text}\n{text}");
        on_small_stack(move || {
            assert_eq!(decode_document_json(&text).unwrap().rules.len(), 2);
            let merged = decode_document_stream(&stream).unwrap();
            assert_eq!(merged.rules.len(), 1);
            let mut encoded = super::super::encode_document_json(&merged, true).unwrap();
            encoded.push('\n');
            assert_eq!(
                super::super::format_document(&stream).unwrap().text,
                encoded
            );
        });
    }

    #[test]
    fn array_match_and_count_selector_shapes() {
        let yaml = "title: Shapes\nsigma-version: 3\nlogsource:\n    product: windows\ndetection:\n    selection_a:\n        EventID: 1\n    selection_b:\n        EventID: 2\n    connections:\n        connections[any].ip|cidr: '10.0.0.0/8'\n    condition: 2 of selection_*\n";
        let collection = parse_sigma_yaml(yaml).unwrap();
        let doc = document(vec![
            lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap(),
        ]);
        let text = super::super::encode_document_json(&doc, false).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value["rules"][0]["detections"]["connections"],
            json!({"ArrayMatch": {
                "field": "connections",
                "quantifier": "any",
                "body": {"AllOf": [{
                    "field": "ip",
                    "matcher": {"Cidr": {"network": "10.0.0.0/8"}},
                    "exists": null
                }]}
            }})
        );
        assert_eq!(
            value["rules"][0]["conditions"][0],
            json!({"Selector": {"quantifier": {"Count": 2}, "pattern": {"Pattern": "selection_*"}}})
        );
        assert_eq!(decode_document_json(&text).unwrap(), doc);
    }
}
