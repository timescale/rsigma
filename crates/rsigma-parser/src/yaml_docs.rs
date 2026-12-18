//! Counting and splitting documents in a YAML stream.

use serde::Deserialize;

/// Most documents [`count_yaml_documents`] reads before it gives up.
const MAX_DOCUMENTS: usize = 1024;

/// Split a YAML stream into its documents' exact text, so the pieces
/// concatenate back to `source`. A document starts at a `---` marker line,
/// unless nothing but comments, blank lines, and directives came before it in
/// the current piece (a stream opener), when a previous `---` already opened
/// an empty document in this piece (consecutive markers), or after a `...`
/// end marker line.
pub(crate) fn split_yaml_documents(source: &str) -> Vec<String> {
    let mut documents: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut has_content = false;
    // Current piece already includes a `---` that opened this document.
    let mut has_doc_marker = false;
    let mut ended = false;
    for line in source.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\n', '\r']);
        let is_marker = |marker: &str| {
            bare.strip_prefix(marker)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        };
        // YAML comments may be indented; trim before recognizing `#`.
        let trimmed = bare.trim();
        let blank = trimmed.is_empty() || trimmed.starts_with('#');
        let start_doc = is_marker("---") && (has_content || has_doc_marker);
        if start_doc || (ended && !blank && !bare.starts_with('%')) {
            documents.push(std::mem::take(&mut current));
            has_content = false;
            has_doc_marker = false;
            ended = false;
        }
        current.push_str(line);
        if is_marker("...") {
            ended = true;
        } else if is_marker("---") {
            has_doc_marker = true;
        } else if !blank && !bare.starts_with('%') {
            has_content = true;
        }
    }
    documents.push(current);
    documents
}

/// Absolute line ranges `[start, end)` for each document in `source`.
///
/// Line numbers are 0-based. Empty input yields one empty range `(0, 0)`.
pub(crate) fn document_line_ranges(source: &str) -> Vec<(usize, usize)> {
    let documents = split_yaml_documents(source);
    let mut ranges = Vec::with_capacity(documents.len());
    let mut line = 0usize;
    for doc in &documents {
        let start = line;
        let end = if doc.is_empty() {
            start
        } else if doc.ends_with('\n') {
            start + doc.matches('\n').count()
        } else {
            // Unterminated last line still occupies one line index.
            start + doc.matches('\n').count() + 1
        };
        ranges.push((start, end));
        line = end;
    }
    ranges
}

/// Count YAML documents, stopping at the first one that fails to parse.
///
/// Iterating `yaml_serde::Deserializer::from_str` does not end after a
/// syntax error: it yields the failed document again on every call, so
/// counting its items never returns for malformed input. This reads each
/// document and returns the first error instead.
///
/// ```rust
/// use rsigma_parser::count_yaml_documents;
///
/// assert_eq!(count_yaml_documents("a: 1\n---\nb: 2\n"), Ok(2));
/// assert!(count_yaml_documents("a: [unclosed\n").is_err());
/// ```
pub fn count_yaml_documents(yaml: &str) -> Result<usize, String> {
    let mut n = 0usize;
    for doc in yaml_serde::Deserializer::from_str(yaml) {
        yaml_serde::Value::deserialize(doc).map_err(|e| format!("YAML parse error: {e}"))?;
        n += 1;
        if n > MAX_DOCUMENTS {
            return Err(format!("more than {MAX_DOCUMENTS} YAML documents"));
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_documents() {
        assert_eq!(count_yaml_documents(""), Ok(1));
        assert_eq!(count_yaml_documents("a: 1\n"), Ok(1));
        assert_eq!(count_yaml_documents("a: 1\n---\nb: 2\n---\nc: 3\n"), Ok(3));
    }

    #[test]
    fn stops_at_the_first_malformed_document() {
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send((
                count_yaml_documents("a: [unclosed\n"),
                count_yaml_documents("a: 1\n---\nb: [unclosed\n---\nc: 3\n"),
                count_yaml_documents(&format!("? {}\n: v\n", "k".repeat(2000))),
                count_yaml_documents(&format!("{}: v\n", "k".repeat(2000))),
            ));
        });
        let (first, second, explicit, implicit) = result
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("finishes within five seconds");
        assert!(first.unwrap_err().starts_with("YAML parse error"));
        assert!(second.unwrap_err().starts_with("YAML parse error"));
        assert_eq!(explicit, Ok(1));
        assert!(implicit.unwrap_err().starts_with("YAML parse error"));
    }

    #[test]
    fn refuses_more_than_the_document_cap() {
        let at_cap = "---\na: 1\n".repeat(MAX_DOCUMENTS);
        assert_eq!(count_yaml_documents(&at_cap), Ok(MAX_DOCUMENTS));
        let over = "---\na: 1\n".repeat(MAX_DOCUMENTS + 1);
        assert_eq!(
            count_yaml_documents(&over),
            Err("more than 1024 YAML documents".to_string())
        );
    }

    #[test]
    fn split_concatenates_to_the_source() {
        for source in [
            "",
            "a: 1\n",
            "# c\n---\na: 1\n---\nb: 2\n",
            "%YAML 1.2\n---\na: 1\n...\n---\nb: 2\n",
            "a: 1\n...\nb: 2\n",
            "a: |\n    --- not a marker\nb: 2\r\n---\r\nc: 3",
        ] {
            assert_eq!(split_yaml_documents(source).concat(), source);
        }
        assert_eq!(split_yaml_documents("a: 1\n---\nb: 2\n").len(), 2);
        assert_eq!(split_yaml_documents("---\na: 1\n").len(), 1);
        assert_eq!(split_yaml_documents("a: 1\n...\nb: 2\n").len(), 2);
    }

    #[test]
    fn split_ignores_indented_comment_before_marker() {
        let source = "  # header\n---\ntitle: A\n";
        let pieces = split_yaml_documents(source);
        assert_eq!(pieces.concat(), source);
        assert_eq!(
            pieces.len(),
            1,
            "indented comment must not open a phantom document: {pieces:?}"
        );
        assert!(pieces[0].contains("title: A"), "{pieces:?}");
        assert_eq!(document_line_ranges(source).len(), 1);
    }

    #[test]
    fn split_keeps_consecutive_empty_documents() {
        let consecutive = "---\n---\ntitle: B\n";
        let pieces = split_yaml_documents(consecutive);
        assert_eq!(pieces.concat(), consecutive);
        assert_eq!(pieces.len(), 2, "{pieces:?}");
        assert_eq!(pieces[0], "---\n");
        assert!(pieces[1].contains("title: B"), "{pieces:?}");

        let empty_middle = "a: 1\n---\n---\nb: 2\n";
        let pieces = split_yaml_documents(empty_middle);
        assert_eq!(pieces.concat(), empty_middle);
        assert_eq!(pieces.len(), 3, "{pieces:?}");
        assert_eq!(
            document_line_ranges(consecutive).len(),
            2,
            "ranges must track empty stream documents"
        );
        assert_eq!(document_line_ranges(empty_middle).len(), 3);
    }

    #[test]
    fn line_ranges_cover_each_document() {
        assert_eq!(document_line_ranges(""), vec![(0, 0)]);
        assert_eq!(document_line_ranges("a: 1\n"), vec![(0, 1)]);
        assert_eq!(
            document_line_ranges("a: 1\n---\nb: 2\n"),
            vec![(0, 1), (1, 3)]
        );
        let ranges = document_line_ranges("title: A\nlevel: high\n---\ntitle: B\nlevel: low\n");
        assert_eq!(ranges, vec![(0, 2), (2, 5)]);
    }
}
