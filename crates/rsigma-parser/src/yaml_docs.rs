//! Counting the documents in a YAML stream.

use serde::Deserialize;

/// Most documents [`count_yaml_documents`] reads before it gives up.
const MAX_DOCUMENTS: usize = 1024;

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
}
