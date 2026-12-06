//! LSP formatting and range formatting backed by the parser's formatter.

use std::path::Path;

use tower_lsp_server::ls_types::{MessageType, Position, Range, TextEdit};

use rsigma_parser::{FormatError, format_yaml, format_yaml_range};

use crate::position::LineIndex;

#[derive(Debug)]
pub(crate) enum Outcome {
    Edits(Vec<TextEdit>),
    Declined {
        message: String,
        level: MessageType,
        show: bool,
    },
}

pub(crate) fn document_edits(path: Option<&Path>, text: &str) -> Outcome {
    if rsigma_ir::document::looks_like_ir_document(path, text) {
        return match rsigma_ir::document::format_document(text) {
            Ok(outcome) => {
                if !outcome.changed {
                    return Outcome::Edits(Vec::new());
                }
                let index = LineIndex::new(text);
                let range = Range::new(Position::new(0, 0), index.position_at(text, text.len()));
                Outcome::Edits(vec![TextEdit::new(range, outcome.text)])
            }
            Err(error) => Outcome::Declined {
                message: format!("rsigma: not formatting: {error}"),
                level: MessageType::WARNING,
                show: false,
            },
        };
    }
    match format_yaml(text) {
        Ok(outcome) => {
            if !outcome.changed {
                return Outcome::Edits(Vec::new());
            }
            let index = LineIndex::new(text);
            let range = Range::new(Position::new(0, 0), index.position_at(text, text.len()));
            Outcome::Edits(vec![TextEdit::new(range, outcome.formatted)])
        }
        Err(error) => decline(error),
    }
}

pub(crate) fn range_edits(path: Option<&Path>, text: &str, range: Range) -> Outcome {
    if rsigma_ir::document::looks_like_ir_document(path, text) {
        return document_edits(path, text);
    }
    let index = LineIndex::new(text);
    let start = index.offset_at(text, range.start);
    let end = index.offset_at(text, range.end);
    let (start, end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };

    match format_yaml_range(text, start, end) {
        Ok(None) => Outcome::Edits(Vec::new()),
        Ok(Some(edit)) => {
            let range = Range::new(
                index.position_at(text, edit.start),
                index.position_at(text, edit.end),
            );
            Outcome::Edits(vec![TextEdit::new(range, edit.replacement)])
        }
        Err(error) => decline(error),
    }
}

fn decline(error: FormatError) -> Outcome {
    let (level, show) = match error {
        FormatError::NotSigma { .. } => (MessageType::INFO, false),
        FormatError::Range(_) => (MessageType::LOG, false),
        FormatError::Guard(_) => (MessageType::WARNING, true),
        _ => (MessageType::WARNING, false),
    };
    Outcome::Declined {
        message: format!("rsigma: not formatting: {error}"),
        level,
        show,
    }
}

#[cfg(test)]
mod tests {
    use insta::assert_debug_snapshot;

    use super::*;

    fn yaml_path() -> Option<&'static Path> {
        Some(Path::new("rule.yml"))
    }

    const BAD_LAYOUT: &str = "title: Test\nlogsource:\n  category: test\ndetection:\n  selection:\n    Field: value\n  condition: selection\n";

    const CANONICAL: &str = "title: Test\nlogsource:\n    category: test\ndetection:\n    selection:\n        Field: value\n    condition: selection\n";

    #[test]
    fn document_edits_rewrite_a_badly_indented_rule() {
        assert_debug_snapshot!(document_edits(yaml_path(), BAD_LAYOUT), @r###"
        Edits(
            [
                TextEdit {
                    range: Range {
                        start: Position {
                            line: 0,
                            character: 0,
                        },
                        end: Position {
                            line: 7,
                            character: 0,
                        },
                    },
                    new_text: "title: Test\nlogsource:\n    category: test\ndetection:\n    selection:\n        Field: value\n    condition: selection\n",
                },
            ],
        )
        "###);
    }

    #[test]
    fn document_edits_are_empty_for_canonical_text() {
        assert_debug_snapshot!(document_edits(yaml_path(), CANONICAL), @r###"
        Edits(
            [],
        )
        "###);
    }

    #[test]
    fn range_edits_format_a_selection() {
        let range = Range::new(Position::new(4, 2), Position::new(4, 11));
        assert_debug_snapshot!(range_edits(yaml_path(), BAD_LAYOUT, range), @r###"
        Edits(
            [
                TextEdit {
                    range: Range {
                        start: Position {
                            line: 4,
                            character: 2,
                        },
                        end: Position {
                            line: 6,
                            character: 22,
                        },
                    },
                    new_text: "selection:\n      Field: value\n  condition: selection",
                },
            ],
        )
        "###);
    }

    #[test]
    fn range_edits_use_utf16_positions() {
        let text = "title: Tést\nlogsource:\n  category: test\ndetection:\n  selection:\n    Field: value\n  condition: selection\n";
        let range = Range::new(Position::new(4, 2), Position::new(4, 11));
        assert_debug_snapshot!(range_edits(yaml_path(), text, range), @r###"
        Edits(
            [
                TextEdit {
                    range: Range {
                        start: Position {
                            line: 4,
                            character: 2,
                        },
                        end: Position {
                            line: 6,
                            character: 22,
                        },
                    },
                    new_text: "selection:\n      Field: value\n  condition: selection",
                },
            ],
        )
        "###);
    }

    #[test]
    fn non_sigma_yaml_is_declined() {
        assert_debug_snapshot!(document_edits(yaml_path(), "name: test\npipeline:\n    - id: one\n"), @r###"
        Declined {
            message: "rsigma: not formatting: document 1 is not a Sigma rule document: no `detection`, `logsource`, `correlation`, or `filter` key",
            level: Info,
            show: false,
        }
        "###);
    }
}

#[cfg(test)]
mod ir_document_tests {
    use super::*;
    use rsigma_ir::{IrDocument, LowerOptions, encode_document_json, lower_rule};
    use rsigma_parser::parse_sigma_yaml;

    fn json_path() -> Option<&'static Path> {
        Some(Path::new("rules.json"))
    }

    fn document(pretty: bool) -> String {
        let yaml = "title: Format\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n";
        let collection = parse_sigma_yaml(yaml).unwrap();
        let rule = lower_rule(&collection.rules[0], &LowerOptions::default()).unwrap();
        let document = IrDocument::new(vec![rule], Vec::new(), None);
        let mut text = encode_document_json(&document, pretty).unwrap();
        if pretty {
            text.push('\n');
        }
        text
    }

    #[test]
    fn ir_document_formats_whole_document() {
        let text = document(false);
        match document_edits(json_path(), &text) {
            Outcome::Edits(edits) => {
                assert_eq!(edits.len(), 1);
                assert_eq!(edits[0].range.start, Position::new(0, 0));
                assert!(
                    edits[0].new_text.starts_with("{\n  "),
                    "{}",
                    edits[0].new_text
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn canonical_ir_document_has_no_edits() {
        let text = document(true);
        match document_edits(json_path(), &text) {
            Outcome::Edits(edits) => assert!(edits.is_empty()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn concatenated_ir_documents_format_as_one() {
        let text = format!(
            "{}{}",
            document(true),
            document(false).replace("\"Format\"", "\"Second\"")
        );
        let range = Range::new(Position::new(1, 0), Position::new(2, 0));
        for outcome in [
            document_edits(json_path(), &text),
            range_edits(json_path(), &text, range),
        ] {
            match outcome {
                Outcome::Edits(edits) => {
                    assert_eq!(edits.len(), 1);
                    let merged =
                        rsigma_ir::document::decode_document_stream(&edits[0].new_text).unwrap();
                    assert_eq!(merged.rules.len(), 2);
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
