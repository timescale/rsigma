//! String-level auto-fix applier shared by the CLI, LSP, and MCP server.
//!
//! The linter attaches an optional [`Fix`](super::Fix) to each
//! [`LintWarning`]. This module turns those fixes into
//! concrete edits on a YAML source string using the `yamlpath`/`yamlpatch`
//! crates, preserving comments and formatting outside the edited spans.
//!
//! Only [`FixDisposition::Safe`] fixes are applied; unsafe fixes are skipped so
//! a batch fixer never makes a change that needs human judgement.
//!
//! # Usage
//!
//! ```rust
//! use rsigma_parser::lint::{lint_yaml_str, fix::apply_fixes_to_source};
//!
//! let source = "title: Test\nStatus: test\nlogsource:\n    category: test\ndetection:\n    sel:\n        field: value\n    condition: sel\n";
//! let warnings = lint_yaml_str(source);
//! let fixable: Vec<_> = warnings.iter().filter(|w| w.fix.is_some()).collect();
//! let outcome = apply_fixes_to_source(source, &fixable);
//! assert!(outcome.fixed_source.contains("status: test"));
//! ```

use std::borrow::Cow;

use yamlpath::{Component, Route};

use super::{FixDisposition, FixPatch, LintWarning};

/// Outcome of applying fixes to a single YAML source string.
#[derive(Debug, Clone)]
pub struct SourceFixOutcome {
    /// The (possibly) rewritten source. Equal to the input when nothing
    /// applied (no safe fixes, all conflicts, or an unparseable document).
    pub fixed_source: String,
    /// Number of safe fixes that applied cleanly.
    pub applied: usize,
    /// Number of safe fixes that could not be applied (patch conflicts or an
    /// unparseable document).
    pub failed: usize,
}

/// Convert an rsigma JSON-pointer path (e.g. "/tags/2", "/detection/sel/CommandLine|contains")
/// into a `yamlpath::Route` with owned components.
///
/// JSON-pointer segments that parse as `usize` become `Index`, others become
/// `Key`, with `~1` and `~0` unescaped to `/` and `~`. Leading "/" is stripped;
/// an empty/root path returns an empty route.
pub fn json_pointer_to_route(path: &str) -> Route<'static> {
    Route::from(
        pointer_segments(path)
            .into_iter()
            .map(|segment| match segment {
                Segment::Index(idx) => Component::Index(idx),
                Segment::Key(key) => Component::Key(Cow::Owned(key)),
            })
            .collect::<Vec<_>>(),
    )
}

enum Segment {
    Index(usize),
    Key(String),
}

fn pointer_segments(path: &str) -> Vec<Segment> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('/')
        .map(|segment| match segment.parse::<usize>() {
            Ok(idx) => Segment::Index(idx),
            Err(_) => Segment::Key(segment.replace("~1", "/").replace("~0", "~")),
        })
        .collect()
}

/// Apply a single [`FixPatch`] to a `yamlpath::Document`, returning a new Document.
///
/// Path keys are matched by their decoded text in every YAML scalar style
/// (plain, single-quoted with `''`, double-quoted with escapes, block scalar
/// keys), so a quoted key is found exactly and never confused with another key
/// that has the same text between its quotes. `ReplaceKey` rewrites the key's
/// exact span. `ReplaceValue`, `ReplaceBool`, and `Remove` delegate to
/// yamlpatch after the keys on the path are swapped for unique plain
/// placeholders, which are put back byte for byte afterwards.
pub fn apply_single_fix_patch(
    doc: &yamlpath::Document,
    patch: &FixPatch,
) -> Result<yamlpath::Document, String> {
    let (path, operation) = match patch {
        FixPatch::ReplaceValue { path, new_value } => (
            path,
            yamlpatch::Op::Replace(yaml_serde::Value::String(new_value.clone())),
        ),
        FixPatch::ReplaceBool { path, new_value } => (
            path,
            yamlpatch::Op::Replace(yaml_serde::Value::Bool(*new_value)),
        ),
        FixPatch::ReplaceKey { path, new_key } => return apply_rename_key(doc, path, new_key),
        FixPatch::Remove { path } => (path, yamlpatch::Op::Remove),
    };
    apply_through_placeholders(doc, path, operation)
}

/// Rename a YAML key in place: the key the decoded `path` names is located in
/// the syntax tree and its exact byte span is replaced. The new key is quoted
/// when YAML would not read it back plain.
pub fn apply_rename_key(
    doc: &yamlpath::Document,
    path: &str,
    new_key: &str,
) -> Result<yamlpath::Document, String> {
    let segments = pointer_segments(path);
    if !matches!(segments.last(), Some(Segment::Key(_))) {
        return Err(format!("key rename needs a key path, got `{path}`"));
    }
    let spans = keys::key_spans(doc.source(), &segments)?;
    let (start, end) = spans
        .last()
        .copied()
        .flatten()
        .ok_or_else(|| format!("no key at `{path}`"))?;
    let mut patched = doc.source().to_string();
    patched.replace_range(
        start..end,
        &crate::style::encode_key(new_key, crate::style::KeyCtx::FieldKey),
    );

    yamlpath::Document::new(patched).map_err(|e| format!("re-parse after key rename failed: {e}"))
}

fn apply_through_placeholders(
    doc: &yamlpath::Document,
    path: &str,
    operation: yamlpatch::Op,
) -> Result<yamlpath::Document, String> {
    let segments = pointer_segments(path);
    let spans = keys::key_spans(doc.source(), &segments)?;
    let source = doc.source();
    let operation_text = match &operation {
        yamlpatch::Op::Replace(value) => yaml_serde::to_string(value).unwrap_or_default(),
        _ => String::new(),
    };
    let mut nonce = 0usize;
    let mut placeholder = || loop {
        let candidate = format!("rsigma-fix-key-{nonce}");
        nonce += 1;
        if !source.contains(&candidate) && !operation_text.contains(&candidate) {
            return candidate;
        }
    };

    let mut swaps: Vec<(usize, usize, String)> = Vec::new();
    let mut route = Vec::with_capacity(segments.len());
    for (segment, span) in segments.iter().zip(&spans) {
        match (segment, span) {
            (Segment::Index(idx), _) => route.push(Component::Index(*idx)),
            (Segment::Key(_), Some((start, end))) => {
                let name = placeholder();
                route.push(Component::Key(Cow::Owned(name.clone())));
                swaps.push((*start, *end, name));
            }
            (Segment::Key(key), None) => return Err(format!("no key `{key}` at `{path}`")),
        }
    }

    let mut swapped = source.to_string();
    let mut originals = Vec::with_capacity(swaps.len());
    for (start, end, name) in swaps.iter().rev() {
        originals.push((name.clone(), source[*start..*end].to_string()));
        swapped.replace_range(*start..*end, name);
    }
    let swapped_doc = yamlpath::Document::new(swapped)
        .map_err(|e| format!("re-parse after key placeholders failed: {e}"))?;
    let patched = yamlpatch::apply_yaml_patches(
        &swapped_doc,
        &[yamlpatch::Patch {
            route: Route::from(route),
            operation,
        }],
    )
    .map_err(|e| e.to_string())?;

    let mut restored = patched.source().to_string();
    for (name, original) in &originals {
        match restored.match_indices(name.as_str()).count() {
            0 => {}
            1 => {
                let at = restored.find(name.as_str()).unwrap_or_default();
                restored.replace_range(at..at + name.len(), original);
            }
            _ => return Err(format!("key placeholder `{name}` was duplicated")),
        }
    }
    yamlpath::Document::new(restored).map_err(|e| format!("re-parse after fix failed: {e}"))
}

/// Locating mapping keys by their decoded text.
mod keys {
    use tree_sitter::Node;

    use super::Segment;

    /// The byte span of the key node for every key segment of `segments`
    /// (`None` for index segments), walking the syntax tree next to the parsed
    /// value so each key compares by the string YAML reads, whatever its style.
    pub(super) fn key_spans(
        source: &str,
        segments: &[Segment],
    ) -> Result<Vec<Option<(usize, usize)>>, String> {
        let value: yaml_serde::Value =
            yaml_serde::from_str(source).map_err(|e| format!("YAML parse failed: {e}"))?;
        let mut parser = tree_sitter::Parser::new();
        let language: tree_sitter::Language = tree_sitter_yaml::LANGUAGE.into();
        parser
            .set_language(&language)
            .map_err(|e| format!("YAML grammar failed to load: {e}"))?;
        let tree = parser
            .parse(source, None)
            .ok_or_else(|| "YAML syntax tree failed to build".to_string())?;
        let mut cursor = tree.root_node().walk();
        let document = tree
            .root_node()
            .named_children(&mut cursor)
            .find(|n| n.kind() == "document")
            .ok_or_else(|| "no YAML document".to_string())?;

        let mut node = content(document);
        let mut value = &value;
        let mut spans = Vec::with_capacity(segments.len());
        for segment in segments {
            let current = node.ok_or_else(|| "path runs past the YAML tree".to_string())?;
            value = untagged(value);
            match (segment, value) {
                (Segment::Key(key), yaml_serde::Value::Mapping(map)) => {
                    let pairs = mapping_pairs(current)?;
                    if pairs.len() != map.len() {
                        return Err("YAML mapping does not line up with its syntax tree".into());
                    }
                    let (index, entry) = map
                        .values()
                        .zip(map.keys())
                        .enumerate()
                        .find(|(_, (_, k))| untagged(k).as_str() == Some(key.as_str()))
                        .map(|(index, (entry, _))| (index, entry))
                        .ok_or_else(|| format!("no key `{key}`"))?;
                    let (key_node, value_node) = pairs[index];
                    let key_node = key_node.ok_or_else(|| format!("key `{key}` has no node"))?;
                    spans.push(Some((key_node.start_byte(), key_node.end_byte())));
                    node = value_node.and_then(content);
                    value = entry;
                }
                (Segment::Index(idx), yaml_serde::Value::Sequence(seq)) => {
                    let items = sequence_items(current)?;
                    if items.len() != seq.len() {
                        return Err("YAML sequence does not line up with its syntax tree".into());
                    }
                    let item = seq.get(*idx).ok_or_else(|| format!("no item {idx}"))?;
                    spans.push(None);
                    node = items[*idx].and_then(content);
                    value = item;
                }
                _ => return Err("path does not match the YAML structure".into()),
            }
        }
        Ok(spans)
    }

    fn untagged(value: &yaml_serde::Value) -> &yaml_serde::Value {
        match value {
            yaml_serde::Value::Tagged(tagged) => untagged(&tagged.value),
            other => other,
        }
    }

    fn is_decoration(node: &Node<'_>) -> bool {
        matches!(node.kind(), "comment" | "anchor" | "tag") || node.kind().ends_with("_directive")
    }

    /// The collection or scalar inside a document, node, or pair value.
    fn content(node: Node<'_>) -> Option<Node<'_>> {
        let mut node = node;
        while matches!(node.kind(), "document" | "block_node" | "flow_node") {
            let mut cursor = node.walk();
            node = node
                .named_children(&mut cursor)
                .find(|child| !is_decoration(child))?;
        }
        Some(node)
    }

    type Pair<'a> = (Option<Node<'a>>, Option<Node<'a>>);

    fn mapping_pairs(node: Node<'_>) -> Result<Vec<Pair<'_>>, String> {
        let mut cursor = node.walk();
        match node.kind() {
            "block_mapping" | "flow_mapping" => Ok(node
                .named_children(&mut cursor)
                .filter_map(|child| match child.kind() {
                    "block_mapping_pair" | "flow_pair" => Some((
                        child.child_by_field_name("key"),
                        child.child_by_field_name("value"),
                    )),
                    "flow_node" => Some((Some(child), None)),
                    _ => None,
                })
                .collect()),
            "flow_pair" => Ok(vec![(
                node.child_by_field_name("key"),
                node.child_by_field_name("value"),
            )]),
            other => Err(format!("expected a YAML mapping, found `{other}`")),
        }
    }

    fn sequence_items(node: Node<'_>) -> Result<Vec<Option<Node<'_>>>, String> {
        let mut cursor = node.walk();
        match node.kind() {
            "block_sequence" => Ok(node
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "block_sequence_item")
                .map(|item| {
                    let mut cursor = item.walk();
                    item.named_children(&mut cursor)
                        .find(|child| child.kind() != "comment")
                })
                .collect()),
            "flow_sequence" => Ok(node
                .named_children(&mut cursor)
                .filter(|child| matches!(child.kind(), "flow_node" | "flow_pair"))
                .map(Some)
                .collect()),
            other => Err(format!("expected a YAML sequence, found `{other}`")),
        }
    }
}

/// Apply every safe fix from `warnings` to `source`, returning the rewritten
/// source plus applied/failed counts.
///
/// Each fix prefers the YAML document whose line range contains the finding's
/// span (the document that owns the reported field). If that document cannot
/// take the patch, documents are tried in reverse order so an `action: repeat`
/// override still wins over an earlier template. Findings without a span are
/// applied only when the file has a single YAML document (the patch target is
/// unambiguous); in a multi-document file they fail instead of reverse-searching,
/// because path existence alone can rewrite an unrelated later document.
/// `Remove` patches that resolve to an `action: global` / `reset` template are
/// counted as failed and do not reverse-search other documents: removing a
/// shared inherited field would break following rules, and falling through
/// could delete the same path on an unrelated sibling override. A fix counts
/// as `applied` only when all of its patches land, the document then reads
/// back as exactly the requested edit, and the edit adds no Sigma parse error;
/// otherwise the document is left as it was and the fix counts as `failed`.
/// Unsafe fixes and warnings without a fix are ignored. An unparseable
/// document fails every safe fix and returns the source unchanged.
pub fn apply_fixes_to_source(source: &str, warnings: &[&LintWarning]) -> SourceFixOutcome {
    let ranges = crate::yaml_docs::document_line_ranges(source);
    let mut documents = split_documents(source);
    let mut applied = 0usize;
    let mut failed = 0usize;

    for warning in warnings {
        let Some(fix) = warning.fix.as_ref() else {
            continue;
        };
        if fix.disposition != FixDisposition::Safe {
            continue;
        }

        let primary = warning.span.and_then(|span| {
            let line = span.start_line as usize;
            ranges
                .iter()
                .position(|&(start, end)| line >= start && line < end)
        });

        // No span in a multi-doc file: do not reverse-search (ambiguous).
        // No span in a single-doc file: that document is the only target.
        if warning.span.is_none() && documents.len() != 1 {
            failed += 1;
            continue;
        }

        let has_remove = fix
            .patches
            .iter()
            .any(|p| matches!(p, FixPatch::Remove { .. }));

        // A Remove that targets an action: global / reset template must fail
        // closed: reverse search can delete the same path on an unrelated
        // sibling (e.g. a detection's own level override).
        if has_remove
            && let Some(idx) = primary
            && is_collection_template(&documents[idx])
        {
            failed += 1;
            continue;
        }

        let mut landed = false;
        if let Some(idx) = primary
            && let Some(fixed) = apply_fix_to_document(&documents[idx], &fix.patches)
        {
            documents[idx] = fixed;
            landed = true;
        }
        if !landed {
            landed = documents.iter_mut().enumerate().rev().any(|(i, document)| {
                if Some(i) == primary {
                    return false;
                }
                if has_remove && is_collection_template(document) {
                    return false;
                }
                match apply_fix_to_document(document, &fix.patches) {
                    Some(fixed) => {
                        *document = fixed;
                        true
                    }
                    None => false,
                }
            });
        }
        if landed {
            applied += 1;
        } else {
            failed += 1;
        }
    }

    SourceFixOutcome {
        fixed_source: documents.concat(),
        applied,
        failed,
    }
}

/// Apply `patches` to one YAML document's text and check the result, returning
/// the fixed text, or `None` when a patch does not land, the text does not
/// change, or the result is not the requested edit.
fn apply_fix_to_document(text: &str, patches: &[FixPatch]) -> Option<String> {
    let mut expected: yaml_serde::Value = yaml_serde::from_str(text).ok()?;
    for patch in patches {
        apply_to_value(&mut expected, patch)?;
    }
    let mut document = yamlpath::Document::new(text.to_string()).ok()?;
    for patch in patches {
        document = apply_single_fix_patch(&document, patch).ok()?;
    }
    let fixed = document.source();
    if fixed == text {
        return None;
    }
    let actual: yaml_serde::Value = yaml_serde::from_str(fixed).ok()?;
    if actual != expected || sigma_errors(fixed) > sigma_errors(text) {
        return None;
    }
    Some(fixed.to_string())
}

fn sigma_errors(text: &str) -> usize {
    crate::parse_sigma_yaml(text).map_or(usize::MAX, |collection| collection.error_count())
}

/// `action: global` / `reset` templates must not accept `Remove` patches: the
/// key is shared with following rules, and per-fragment parse checks miss that.
fn is_collection_template(text: &str) -> bool {
    let Ok(value) = yaml_serde::from_str::<yaml_serde::Value>(text) else {
        return false;
    };
    value
        .as_mapping()
        .and_then(|m| m.get(yaml_serde::Value::String("action".into())))
        .and_then(|v| v.as_str())
        .is_some_and(|action| action == "global" || action == "reset")
}

/// Apply one patch to a parsed value, the way the source edit should change it.
fn apply_to_value(root: &mut yaml_serde::Value, patch: &FixPatch) -> Option<()> {
    let (path, edit) = match patch {
        FixPatch::ReplaceValue { path, new_value } => (
            path,
            Edit::Replace(yaml_serde::Value::String(new_value.clone())),
        ),
        FixPatch::ReplaceBool { path, new_value } => {
            (path, Edit::Replace(yaml_serde::Value::Bool(*new_value)))
        }
        FixPatch::ReplaceKey { path, new_key } => (path, Edit::Rename(new_key)),
        FixPatch::Remove { path } => (path, Edit::Remove),
    };
    let mut segments = pointer_segments(path);
    let last = segments.pop()?;
    let mut parent = root;
    for segment in segments {
        parent = match (segment, parent) {
            (Segment::Index(idx), yaml_serde::Value::Sequence(seq)) => seq.get_mut(idx)?,
            (Segment::Key(key), yaml_serde::Value::Mapping(map)) => map.get_mut(key.as_str())?,
            _ => return None,
        };
    }
    match (last, parent, edit) {
        (Segment::Index(idx), yaml_serde::Value::Sequence(seq), Edit::Replace(value)) => {
            *seq.get_mut(idx)? = value;
        }
        (Segment::Index(idx), yaml_serde::Value::Sequence(seq), Edit::Remove) => {
            if idx >= seq.len() {
                return None;
            }
            seq.remove(idx);
        }
        (Segment::Key(key), yaml_serde::Value::Mapping(map), Edit::Replace(value)) => {
            *map.get_mut(key.as_str())? = value;
        }
        (Segment::Key(key), yaml_serde::Value::Mapping(map), Edit::Remove) => {
            map.shift_remove(key.as_str())?;
        }
        (Segment::Key(key), yaml_serde::Value::Mapping(map), Edit::Rename(new_key)) => {
            if key != new_key && map.contains_key(new_key) {
                return None;
            }
            map.get(key.as_str())?;
            let renamed: yaml_serde::Mapping = std::mem::take(map)
                .into_iter()
                .map(|(k, v)| {
                    if k.as_str() == Some(key.as_str()) {
                        (yaml_serde::Value::String(new_key.to_string()), v)
                    } else {
                        (k, v)
                    }
                })
                .collect();
            *map = renamed;
        }
        _ => return None,
    }
    Some(())
}

enum Edit<'a> {
    Replace(yaml_serde::Value),
    Rename(&'a str),
    Remove,
}

fn split_documents(source: &str) -> Vec<String> {
    crate::yaml_docs::split_yaml_documents(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lint::lint_yaml_str;
    use insta::assert_snapshot;

    #[test]
    fn json_pointer_root() {
        let route = json_pointer_to_route("/");
        assert!(route.is_empty());
    }

    #[test]
    fn json_pointer_empty() {
        let route = json_pointer_to_route("");
        assert!(route.is_empty());
    }

    #[test]
    fn json_pointer_simple_key() {
        let route = json_pointer_to_route("/status");
        assert_snapshot!(format!("{route:?}"), @r#"Route { route: [Key("status")] }"#);
    }

    #[test]
    fn json_pointer_nested() {
        let route = json_pointer_to_route("/logsource/category");
        assert_snapshot!(format!("{route:?}"), @r#"Route { route: [Key("logsource"), Key("category")] }"#);
    }

    #[test]
    fn json_pointer_with_index() {
        let route = json_pointer_to_route("/tags/2");
        assert_snapshot!(format!("{route:?}"), @r#"Route { route: [Key("tags"), Index(2)] }"#);
    }

    #[test]
    fn json_pointer_detection_path() {
        let route = json_pointer_to_route("/detection/selection/CommandLine|contains");
        assert_snapshot!(format!("{route:?}"), @r#"Route { route: [Key("detection"), Key("selection"), Key("CommandLine|contains")] }"#);
    }

    #[test]
    fn fix_replace_value_on_file() {
        let yaml = "title: Test\nstatus: experimetal\nlevel: medium\n";
        let doc = yamlpath::Document::new(yaml.to_string()).unwrap();
        let route = json_pointer_to_route("/status");
        let patch = yamlpatch::Patch {
            route,
            operation: yamlpatch::Op::Replace(yaml_serde::Value::String(
                "experimental".to_string(),
            )),
        };
        let result = yamlpatch::apply_yaml_patches(&doc, &[patch]).unwrap();
        assert_snapshot!(result.source(), @r"
        title: Test
        status: experimental
        level: medium
        ");
    }

    #[test]
    fn fix_remove_on_file() {
        let yaml = "title: Test\ntags:\n  - attack.execution\n  - attack.execution\n  - attack.defense_evasion\n";
        let doc = yamlpath::Document::new(yaml.to_string()).unwrap();
        let route = json_pointer_to_route("/tags/1");
        let patch = yamlpatch::Patch {
            route,
            operation: yamlpatch::Op::Remove,
        };
        let result = yamlpatch::apply_yaml_patches(&doc, &[patch]).unwrap();
        assert_snapshot!(result.source(), @r"
        title: Test
        tags:
          - attack.execution
          - attack.defense_evasion
        ");
    }

    #[test]
    fn fix_rename_key_top_level() {
        let yaml = "title: Test\nStatus: experimental\nlevel: medium\n";
        let doc = yamlpath::Document::new(yaml.to_string()).unwrap();
        let result = apply_rename_key(&doc, "/Status", "status").unwrap();
        assert_snapshot!(result.source(), @r"
        title: Test
        status: experimental
        level: medium
        ");
    }

    #[test]
    fn fix_rename_key_nested() {
        let yaml = "title: Test\nlogsource:\n    Category: test\n    product: windows\n";
        let doc = yamlpath::Document::new(yaml.to_string()).unwrap();
        let result = apply_rename_key(&doc, "/logsource/Category", "category").unwrap();
        assert_snapshot!(result.source(), @r"
        title: Test
        logsource:
            category: test
            product: windows
        ");
    }

    #[test]
    fn fix_rename_detection_key_with_modifiers() {
        let yaml = "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        Cmd|all|re:\n            - foo\n            - bar\n    condition: sel\n";
        let doc = yamlpath::Document::new(yaml.to_string()).unwrap();
        let result = apply_rename_key(&doc, "/detection/sel/Cmd|all|re", "Cmd|re").unwrap();
        assert_snapshot!(result.source(), @r"
        title: Test
        logsource:
            category: test
        detection:
            sel:
                Cmd|re:
                    - foo
                    - bar
            condition: sel
        ");
    }

    #[test]
    fn sequential_patches_reparse_correctly() {
        let yaml = "title: Test\ntags:\n  - a\n  - a\n  - b\n  - b\n  - c\n";
        let doc = yamlpath::Document::new(yaml.to_string()).unwrap();

        let patch1 = yamlpatch::Patch {
            route: json_pointer_to_route("/tags/1"),
            operation: yamlpatch::Op::Remove,
        };
        let doc = yamlpatch::apply_yaml_patches(&doc, &[patch1]).unwrap();

        // After removing index 1, the array is [a, b, b, c].
        let patch2 = yamlpatch::Patch {
            route: json_pointer_to_route("/tags/2"),
            operation: yamlpatch::Op::Remove,
        };
        let doc = yamlpatch::apply_yaml_patches(&doc, &[patch2]).unwrap();

        assert_snapshot!(doc.source(), @r"
        title: Test
        tags:
          - a
          - b
          - c
        ");
    }

    #[test]
    fn apply_fixes_to_source_corrects_invalid_status() {
        let source = "title: Test\nstatus: expreimental\nlogsource:\n    category: test\ndetection:\n    sel:\n        field: value\n    condition: sel\n";
        let warnings = lint_yaml_str(source);
        let fixable: Vec<&LintWarning> = warnings.iter().filter(|w| w.fix.is_some()).collect();
        let outcome = apply_fixes_to_source(source, &fixable);
        assert_eq!(outcome.applied, 1);
        assert_eq!(outcome.failed, 0);
        assert!(outcome.fixed_source.contains("status: experimental"));
        assert!(!outcome.fixed_source.contains("expreimental"));
    }

    #[test]
    fn apply_fixes_to_source_no_fixes_returns_input() {
        let source = "title: Test\nstatus: test\nlogsource:\n    category: test\ndetection:\n    sel:\n        field: value\n    condition: sel\n";
        let outcome = apply_fixes_to_source(source, &[]);
        assert_eq!(outcome.applied, 0);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.fixed_source, source);
    }

    #[test]
    fn apply_fixes_to_source_skips_unparseable() {
        let warning_src = "title: Test\nStatus: test\n";
        let warnings = lint_yaml_str(warning_src);
        let fixable: Vec<&LintWarning> = warnings.iter().filter(|w| w.fix.is_some()).collect();
        // An unparseable YAML document fails every safe fix and is returned as-is.
        let broken = "title: [unterminated\n";
        let outcome = apply_fixes_to_source(broken, &fixable);
        assert_eq!(outcome.applied, 0);
        assert_eq!(outcome.fixed_source, broken);
    }

    fn fix_all(source: &str) -> SourceFixOutcome {
        let warnings = lint_yaml_str(source);
        let fixable: Vec<&LintWarning> = warnings.iter().filter(|w| w.fix.is_some()).collect();
        apply_fixes_to_source(source, &fixable)
    }

    fn field_names(source: &str) -> Vec<String> {
        let collection = crate::parse_sigma_yaml(source).unwrap();
        assert!(!collection.has_errors(), "{:?}", collection.diagnostics);
        let mut names = Vec::new();
        for rule in &collection.rules {
            for detection in rule.detection.named.values() {
                if let crate::ast::Detection::AllOf(items) = detection {
                    for item in items {
                        names.push(format!(
                            "{}|{:?}",
                            item.field.name.as_deref().unwrap_or(""),
                            item.field.modifiers
                        ));
                    }
                }
            }
        }
        names
    }

    #[test]
    fn wildcard_only_fix_writes_a_boolean() {
        let source = "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        CommandLine: '*'\n    condition: sel\n";
        let outcome = fix_all(source);
        assert_eq!(outcome.applied, 1, "{}", outcome.fixed_source);
        assert!(
            outcome.fixed_source.contains("CommandLine|exists: true\n"),
            "{}",
            outcome.fixed_source
        );
        assert_eq!(field_names(&outcome.fixed_source), ["CommandLine|[Exists]"]);
    }

    #[test]
    fn renamed_keys_stay_quoted_when_yaml_needs_it() {
        for key in [
            "x: y",
            "#hash",
            "a #b",
            "- dash",
            "tab\there",
            "{flow}",
            "\"dq\"",
        ] {
            let source = format!(
                "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        {}: v\n    condition: sel\n",
                crate::style::encode_key(&format!("{key}|all"), crate::style::KeyCtx::FieldKey)
            );
            let outcome = fix_all(&source);
            assert_eq!(outcome.applied, 1, "{key:?}: {}", outcome.fixed_source);
            assert_eq!(field_names(&outcome.fixed_source), [format!("{key}|[]")]);
        }
    }

    /// Field keys in every YAML scalar style, with the text they decode to.
    const KEY_STYLES: &[(&str, &str)] = &[
        ("plain", "plain"),
        ("'it''s'", "it's"),
        ("'a''''b'", "a''b"),
        ("'back\\slash'", "back\\slash"),
        ("\"tab\\there\"", "tab\there"),
        ("\"quote\\\"d\"", "quote\"d"),
        ("\"uni\\u00e9\"", "uni\u{e9}"),
        ("\"it's\"", "it's"),
        ("\"sq''\"", "sq''"),
    ];

    fn with_modifier(written: &str, modifier: &str) -> String {
        match written.chars().next() {
            Some(q @ ('\'' | '"')) => {
                format!("{}{modifier}{q}", &written[..written.len() - 1])
            }
            _ => format!("{written}{modifier}"),
        }
    }

    #[test]
    fn renames_preserve_keys_in_every_scalar_style() {
        for (written, decoded) in KEY_STYLES {
            let source = format!(
                "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        {}: v\n    condition: sel\n",
                with_modifier(written, "|all")
            );
            let outcome = fix_all(&source);
            assert_eq!(outcome.applied, 1, "{written}: {}", outcome.fixed_source);
            assert_eq!(
                field_names(&outcome.fixed_source),
                [format!("{decoded}|[]")],
                "{written}"
            );
        }
    }

    #[test]
    fn rename_then_replace_preserves_keys_in_every_scalar_style() {
        for (written, decoded) in KEY_STYLES {
            let source = format!(
                "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        {written}: '*'\n    condition: sel\n"
            );
            let outcome = fix_all(&source);
            assert_eq!(outcome.applied, 1, "{written}: {}", outcome.fixed_source);
            assert_eq!(
                field_names(&outcome.fixed_source),
                [format!("{decoded}|[Exists]")],
                "{written}"
            );
        }
    }

    #[test]
    fn renames_preserve_explicit_and_flow_keys() {
        for (key_text, decoded) in [
            ("? |-\n            blk|all\n        : v", "blk"),
            ("? 'ex''pl|all'\n        : v", "ex'pl"),
        ] {
            let source = format!(
                "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        {key_text}\n    condition: sel\n"
            );
            let outcome = fix_all(&source);
            assert_eq!(outcome.applied, 1, "{key_text}: {}", outcome.fixed_source);
            assert_eq!(
                field_names(&outcome.fixed_source),
                [format!("{decoded}|[]")]
            );
        }
        let source = "title: Test\nlogsource:\n    category: test\ndetection:\n    sel: {'fl''ow|all': v, other: w}\n    condition: sel\n";
        let outcome = fix_all(source);
        assert_eq!(outcome.applied, 1, "{}", outcome.fixed_source);
        let mut names = field_names(&outcome.fixed_source);
        names.sort();
        assert_eq!(names, ["fl'ow|[]", "other|[]"]);
    }

    #[test]
    fn value_and_remove_fixes_follow_escaped_keys() {
        let source = "title: Test\n\"t\\x61gs\":\n    - attack.t1\n    - attack.t1\n'log''source': x\n\"logsource\":\n    \"cat\\x65gory\": WinDows\ndetection:\n    sel:\n        a: b\n    condition: sel\n";
        let outcome = fix_all(source);
        assert_eq!(outcome.applied, 2, "{}", outcome.fixed_source);
        assert_eq!(
            outcome.fixed_source,
            "title: Test\n\"t\\x61gs\":\n    - attack.t1\n'log''source': x\n\"logsource\":\n    \"cat\\x65gory\": windows\ndetection:\n    sel:\n        a: b\n    condition: sel\n"
        );
    }

    #[test]
    fn a_rename_never_touches_a_key_with_the_same_raw_text() {
        // `'a\tb'` holds a backslash and a `t`; `"a\tb"` holds a tab. Both
        // have the same text between their quotes.
        let source = "title: Test\nlogsource:\n    category: test\ndetection:\n    sel:\n        'a\\tb|all': [x, y]\n        \"a\\tb|all\": v\n    condition: sel\n";
        let outcome = fix_all(source);
        assert_eq!(outcome.applied, 1, "{}", outcome.fixed_source);
        assert!(
            outcome.fixed_source.contains("'a\\tb|all': [x, y]"),
            "{}",
            outcome.fixed_source
        );
        let mut names = field_names(&outcome.fixed_source);
        names.sort();
        assert_eq!(names, ["a\tb|[]", "a\\tb|[All]"]);
    }

    #[test]
    fn fixes_land_on_the_document_they_came_from() {
        let source = "title: One\nstatus: test\nlogsource:\n    category: test\ndetection:\n    sel:\n        a: b\n    condition: sel\n---\ntitle: Two\nStatus: test\nlogsource:\n    category: test\ndetection:\n    sel:\n        a: b\n    condition: sel\n";
        let outcome = fix_all(source);
        assert_eq!(outcome.applied, 1);
        let (first, second) = outcome.fixed_source.split_once("---\n").unwrap();
        assert!(first.contains("status: test") && !first.contains("Status"));
        assert!(second.contains("status: test") && !second.contains("Status"));
    }

    #[test]
    fn identical_inherited_fixes_apply_once() {
        let source = "\
action: global
status: expreimental
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
title: Rule A
---
title: Rule B
";
        let outcome = fix_all(source);
        assert_eq!(outcome.failed, 0, "{outcome:?}");
        assert_eq!(outcome.applied, 1, "{outcome:?}");
        assert!(outcome.fixed_source.contains("status: experimental"));
        assert!(!outcome.fixed_source.contains("expreimental"));
    }

    #[test]
    fn remove_fix_does_not_strip_shared_global_level() {
        let source = "\
action: global
level: high
logsource:
    category: test
---
title: Detection
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
detection:
    sel:
        a: b
    condition: sel
---
title: Filter
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
filter:
    rules:
        - 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
    selection:
        User: admin
    condition: selection
";
        let warnings = lint_yaml_str(source);
        assert!(
            warnings
                .iter()
                .any(|w| w.rule == super::super::LintRule::FilterHasLevel),
            "expected filter_has_level: {warnings:?}"
        );
        let outcome = fix_all(source);
        let global = outcome
            .fixed_source
            .split("---\n")
            .next()
            .expect("global document");
        assert!(
            global.contains("level: high"),
            "shared global level must remain: {global}"
        );
        let after = lint_yaml_str(&outcome.fixed_source);
        assert!(
            after
                .iter()
                .all(|w| w.rule != super::super::LintRule::MissingLevel),
            "detection must not lose inherited level: {after:?}"
        );
    }

    #[test]
    fn remove_on_global_does_not_reverse_onto_sibling_override() {
        // Global level is protected; detection overrides to low; filter inherits
        // the global. Refusing the template Remove must not delete detection's low.
        let source = "\
action: global
level: high
logsource:
    category: test
---
title: Detection
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
level: low
detection:
    sel:
        a: b
    condition: sel
---
title: Filter
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
filter:
    rules:
        - 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
    selection:
        User: admin
    condition: selection
";
        let outcome = fix_all(source);
        let parts: Vec<_> = outcome.fixed_source.split("---\n").collect();
        assert!(
            parts[0].contains("level: high"),
            "global level must remain: {}",
            parts[0]
        );
        assert!(
            parts[1].contains("level: low"),
            "detection override must not be removed by reverse search: {}",
            parts[1]
        );
    }

    #[test]
    fn remove_fix_still_strips_level_owned_by_the_filter() {
        let source = "\
title: Filter
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
logsource:
    category: test
level: high
filter:
    rules:
        - 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
    selection:
        User: admin
    condition: selection
";
        let outcome = fix_all(source);
        assert!(outcome.applied >= 1, "{outcome:?}");
        assert!(
            !outcome.fixed_source.contains("level:"),
            "owned level should be removed: {}",
            outcome.fixed_source
        );
    }

    #[test]
    fn repeat_fix_does_not_rewrite_newer_stable_global_for_older_typo() {
        let source = "\
title: First
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
action: global
status: expreimental
---
action: repeat
title: Repeat One
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
---
action: global
status: stable
---
action: repeat
title: Repeat Two
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
";
        let outcome = fix_all(source);
        assert!(outcome.applied >= 1, "{outcome:?}");
        let parts: Vec<_> = outcome.fixed_source.split("---\n").collect();
        assert!(
            parts[1].contains("status: experimental") && !parts[1].contains("expreimental"),
            "early typo global should be fixed: {}",
            parts[1]
        );
        assert!(
            parts[3].contains("status: stable"),
            "later stable global must not be rewritten: {}",
            parts[3]
        );
        assert!(
            !parts[3].contains("experimental"),
            "later stable global must not be rewritten: {}",
            parts[3]
        );
    }

    #[test]
    fn repeat_fix_does_not_rewrite_valid_global_when_override_has_typo() {
        let source = "\
action: global
status: stable
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
title: Override
status: expreimental
---
action: repeat
title: Repeat One
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
---
action: repeat
title: Repeat Two
id: 8e0b1a6d-4c3b-5a2f-9d1e-0f9a8b7c6d5e
";
        let outcome = fix_all(source);
        assert!(outcome.applied >= 1, "{outcome:?}");
        assert!(
            outcome
                .fixed_source
                .contains("action: global\nstatus: stable\n")
                || outcome
                    .fixed_source
                    .lines()
                    .any(|l| l.trim() == "status: stable"),
            "global status must stay stable: {}",
            outcome.fixed_source
        );
        // The first document block is the global template.
        let global = outcome
            .fixed_source
            .split("---\n")
            .next()
            .expect("global document");
        assert!(
            global.contains("status: stable"),
            "global must not become experimental: {global}"
        );
        assert!(
            !global.contains("experimental"),
            "global must not become experimental: {global}"
        );
        assert!(
            outcome.fixed_source.contains("status: experimental"),
            "override typo should be fixed: {}",
            outcome.fixed_source
        );
    }

    #[test]
    fn repeat_override_fix_lands_on_the_repeat_document() {
        // Doc 1 is valid; doc 2 repeats it with a typo'd status. The merged
        // finding's fix must rewrite the repeat document, not the first rule.
        let source = "\
title: First
status: test
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
action: repeat
title: Second
id: 9f1c2b7e-5d4a-4c3b-8e2f-1a0b9c8d7e6f
status: expreimental
";
        let outcome = fix_all(source);
        assert!(outcome.applied >= 1, "{outcome:?}");
        let (first, second) = outcome.fixed_source.split_once("---\n").unwrap();
        assert!(
            first.contains("status: test"),
            "first document must stay valid: {first}"
        );
        assert!(
            !first.contains("expreimental") && !first.contains("experimental"),
            "fix must not rewrite the first document: {first}"
        );
        assert!(
            second.contains("status: experimental"),
            "repeat document should be fixed: {second}"
        );
        assert!(
            !second.contains("expreimental"),
            "typo should be gone from the repeat document: {second}"
        );
    }

    #[test]
    fn identical_findings_in_two_documents_are_fixed_once_each() {
        let doc = "title: T\nStatus: test\nlogsource:\n    category: test\ndetection:\n    sel:\n        a: b\n    condition: sel\n";
        let source = format!("{doc}---\n{doc}");
        let outcome = fix_all(&source);
        assert_eq!(outcome.applied, 2);
        assert!(!outcome.fixed_source.contains("Status"));
        assert_eq!(outcome.fixed_source.matches("status: test").count(), 2);
    }

    #[test]
    fn quoted_status_typo_fix_does_not_rewrite_later_valid_status() {
        let source = "\
title: First
\"status\": expreimental
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
title: Second
status: stable
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
";
        let outcome = fix_all(source);
        assert!(outcome.applied >= 1, "{outcome:?}");
        let (first, second) = outcome.fixed_source.split_once("---\n").unwrap();
        assert!(
            first.contains("experimental"),
            "quoted-key typo should be fixed: {first}"
        );
        assert!(
            !first.contains("expreimental"),
            "typo should be gone from the first document: {first}"
        );
        assert!(
            second.contains("status: stable"),
            "second document must stay stable: {second}"
        );
        assert!(
            !second.contains("experimental"),
            "fix must not rewrite the later valid status: {second}"
        );
    }

    #[test]
    fn spanless_fix_does_not_rewrite_later_valid_status() {
        use super::super::{Fix, FixDisposition, FixPatch, LintRule, LintWarning, Severity};

        let source = "\
title: First
status: expreimental
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
title: Second
status: stable
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
";
        let warning = LintWarning {
            rule: LintRule::InvalidStatus,
            severity: Severity::Error,
            message: "invalid status".into(),
            path: "/status".into(),
            span: None,
            fix: Some(Fix {
                title: "set status".into(),
                disposition: FixDisposition::Safe,
                patches: vec![FixPatch::ReplaceValue {
                    path: "/status".into(),
                    new_value: "experimental".into(),
                }],
            }),
        };
        let outcome = apply_fixes_to_source(source, &[&warning]);
        assert_eq!(outcome.applied, 0, "{outcome:?}");
        assert_eq!(outcome.failed, 1, "{outcome:?}");
        assert_eq!(outcome.fixed_source, source);
    }

    #[test]
    fn earlier_typo_fix_does_not_rewrite_later_valid_status() {
        // Doc 1 has the typo; doc 2 is already valid. The fix for doc 1 must
        // not land on doc 2's status: stable via reverse search.
        let source = "\
title: First
status: expreimental
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
---
title: Second
status: stable
logsource:
    category: test
detection:
    sel:
        a: b
    condition: sel
level: low
";
        let outcome = fix_all(source);
        assert!(outcome.applied >= 1, "{outcome:?}");
        let (first, second) = outcome.fixed_source.split_once("---\n").unwrap();
        assert!(
            first.contains("status: experimental"),
            "first document should be fixed: {first}"
        );
        assert!(
            !first.contains("expreimental"),
            "typo should be gone from the first document: {first}"
        );
        assert!(
            second.contains("status: stable"),
            "second document must stay stable: {second}"
        );
        assert!(
            !second.contains("experimental"),
            "fix must not rewrite the later valid status: {second}"
        );
    }

    #[test]
    fn a_patch_with_the_wrong_result_is_not_applied() {
        let source = "title: Test\nStatus: test\nstatus: stable\n";
        let rename = FixPatch::ReplaceKey {
            path: "/Status".into(),
            new_key: "status".into(),
        };
        assert!(apply_fix_to_document(source, &[rename]).is_none());

        let missing = FixPatch::ReplaceValue {
            path: "/level".into(),
            new_value: "high".into(),
        };
        assert!(apply_fix_to_document(source, &[missing]).is_none());
    }

    #[test]
    fn json_pointer_unescapes_slash_and_tilde() {
        let route = json_pointer_to_route("/detection/a~1b/c~0d~01");
        assert_snapshot!(format!("{route:?}"), @r#"Route { route: [Key("detection"), Key("a/b"), Key("c~d~1")] }"#);
    }
}
