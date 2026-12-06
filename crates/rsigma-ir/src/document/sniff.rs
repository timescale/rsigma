//! Recognizing IR documents by path and content.

use std::path::Path;

use serde::Deserialize;

use super::{IR_DOCUMENT_FORMAT, json_extension, strip_bom};
use rsigma_parser::walk::{WalkedFile, has_yaml_extension};

#[derive(Deserialize)]
struct Probe {
    format: Option<serde_json::Value>,
    ir_schema_version: Option<serde_json::Value>,
}

/// Whether `content` looks like an IR document.
///
/// With a path, the extension must be `json`. Then, after stripping a byte
/// order mark and leading whitespace, the content must start with `{`, and
/// either a probe decode names the format or version, or the probe fails and
/// the content contains `"rsigma-ir"` (which covers a truncated document or
/// several concatenated documents). Without a path only the probe counts, so
/// inline YAML that mentions `rsigma-ir` is never mistaken for a document.
pub fn looks_like_ir_document(path: Option<&Path>, content: &str) -> bool {
    if let Some(path) = path
        && !json_extension(path)
    {
        return false;
    }
    let content = strip_bom(content);
    let trimmed = content.trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    match serde_json::from_str::<Probe>(trimmed) {
        Ok(probe) => {
            probe.format.as_ref().is_some_and(|format| {
                format
                    .as_str()
                    .is_some_and(|format| format == IR_DOCUMENT_FORMAT)
            }) || probe.ir_schema_version.is_some()
        }
        Err(_) => path.is_some() && content.contains(IR_DOCUMENT_FORMAT),
    }
}

/// Whether `path` is an IR document.
///
/// A non-`json` extension is `Ok(false)` without reading the file. A file
/// that is not UTF-8 is judged by its decoded text (UTF-16 with a byte order
/// mark, else UTF-8 with invalid bytes replaced), so a document saved in
/// another encoding is still recognized and its loader reports the encoding.
pub fn is_ir_document_file(path: &Path) -> std::io::Result<bool> {
    ir_document_at(path, path)
}

/// Whether `path` is a Sigma YAML rule file or an IR document.
///
/// A `json` file that is not an IR document is never a rule file, so a
/// `package.json` in a rule directory stays ignored. A `json` file that
/// cannot be read counts as a rule file, so its loader reports the error.
///
/// This reads `json` files. In a directory walk use
/// [`RULE_FILE_READER`](super::RULE_FILE_READER) with
/// [`RuleFileReader::walk_options`](rsigma_parser::RuleFileReader::walk_options)
/// instead, which reads a file only once it is known to lie inside the walk's
/// boundary.
pub fn is_rule_file(path: &Path) -> bool {
    has_yaml_extension(path) || ir_document_at(path, path).unwrap_or(json_extension(path))
}

/// Whether `path` may be a rule file, judged by its extension alone: `.yml`,
/// `.yaml`, or `.json`.
pub(crate) fn has_rule_file_extension(path: &Path) -> bool {
    has_yaml_extension(path) || json_extension(path)
}

/// [`is_rule_file`] for a walked file: the extension of the path as reached
/// from the walk root, and the content at its canonical location.
pub(crate) fn is_walked_rule_file(file: &WalkedFile) -> bool {
    has_yaml_extension(&file.path)
        || ir_document_at(&file.path, &file.real_path).unwrap_or(json_extension(&file.path))
}

/// Whether the file at `real_path` is an IR document, with the extension
/// judged on `path`.
pub(crate) fn ir_document_at(path: &Path, real_path: &Path) -> std::io::Result<bool> {
    if !json_extension(path) {
        return Ok(false);
    }
    let bytes = std::fs::read(real_path)?;
    Ok(looks_like_ir_document(Some(path), &decode_text(&bytes)))
}

/// Decode file bytes for sniffing: UTF-8, UTF-16 with a byte order mark, or
/// UTF-8 with invalid bytes replaced.
fn decode_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = rest.chunks_exact(2).map(|pair| unit([pair[0], pair[1]]));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes).into(),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes).into(),
        _ => String::from_utf8_lossy(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_cases() {
        let document = r#"{"format":"rsigma-ir","ir_schema_version":4,"rules":[]}"#;
        assert!(looks_like_ir_document(
            Some(Path::new("rules.json")),
            document
        ));
        assert!(looks_like_ir_document(
            Some(Path::new("RULES.JSON")),
            document
        ));
        assert!(looks_like_ir_document(
            Some(Path::new("rules.json")),
            r#"{"ir_schema_version":4,"rules":[]}"#
        ));
        assert!(looks_like_ir_document(
            Some(Path::new("rules.json")),
            r#"{"format":"rsigma-ir","rules":["#
        ));
        assert!(looks_like_ir_document(
            Some(Path::new("rules.json")),
            "{\"format\":\"rsigma-ir\"}\n{\"format\":\"rsigma-ir\"}"
        ));

        assert!(!looks_like_ir_document(
            Some(Path::new("rules.yml")),
            document
        ));
        assert!(!looks_like_ir_document(
            Some(Path::new("rule.json")),
            r#"{"title":"Sigma rule","detection":{}}"#
        ));
        assert!(!looks_like_ir_document(Some(Path::new("empty.json")), ""));
        assert!(!looks_like_ir_document(Some(Path::new("array.json")), "[]"));

        assert!(looks_like_ir_document(None, document));
        assert!(!looks_like_ir_document(
            None,
            r#"{"format":"rsigma-ir","rules":["#
        ));
        assert!(!looks_like_ir_document(
            None,
            "title: Mentions rsigma-ir in text\nlogsource:\n    product: windows\n"
        ));
    }

    #[test]
    fn is_ir_document_file_ignores_other_extensions_without_reading() {
        assert!(!is_ir_document_file(Path::new("/nonexistent/rules.yml")).unwrap());
        assert!(is_ir_document_file(Path::new("/nonexistent/package.json")).is_err());
    }

    #[test]
    fn is_rule_file_cases() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.yml"), "title: A\n").unwrap();
        std::fs::write(
            dir.path().join("b.json"),
            r#"{"format":"rsigma-ir","ir_schema_version":4}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"x"}"#).unwrap();
        assert!(is_rule_file(&dir.path().join("a.yml")));
        assert!(is_rule_file(&dir.path().join("b.json")));
        assert!(!is_rule_file(&dir.path().join("package.json")));
        assert!(is_rule_file(&dir.path().join("unreadable.json")));
        assert!(!is_rule_file(&dir.path().join("unreadable.txt")));
    }

    #[test]
    fn documents_in_other_encodings_are_recognized() {
        let document = r#"{"format":"rsigma-ir","ir_schema_version":4,"rules":[]}"#;
        let dir = tempfile::tempdir().unwrap();
        let mut little = vec![0xFF, 0xFE];
        little.extend(document.encode_utf16().flat_map(u16::to_le_bytes));
        let mut big = vec![0xFE, 0xFF];
        big.extend(document.encode_utf16().flat_map(u16::to_be_bytes));
        let mut latin = document.as_bytes().to_vec();
        latin.splice(1..1, [0xE9]);
        for (name, bytes) in [
            ("little.json", little),
            ("big.json", big),
            ("latin.json", latin),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            assert!(is_ir_document_file(&path).unwrap(), "{name}");
        }
        let mut other = vec![0xFF, 0xFE];
        other.extend(r#"{"name":"x"}"#.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(dir.path().join("other.json"), other).unwrap();
        assert!(!is_ir_document_file(&dir.path().join("other.json")).unwrap());
    }
}
