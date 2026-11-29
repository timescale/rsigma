//! Golden tests for the Fibratus backend.
//!
//! Each case is a `.yml` Sigma rule in `tests/golden/fibratus/` paired with an
//! expected-output file named `{name}.{format}.expected`. The test parses the
//! YAML, drives conversion through the same `convert_collection` entry point
//! the CLI uses, and asserts exact string equality.
//!
//! Most cases use the bare `expr` format (the filter expression, which is what
//! the item/condition conversion produces); a couple use the `default` YAML
//! envelope so the rule wrapper is covered too.
//!
//! To regenerate expected files after an intentional change, run with
//! `RSIGMA_UPDATE_GOLDEN=1`:
//!
//! ```sh
//! RSIGMA_UPDATE_GOLDEN=1 cargo test -p rsigma-convert --test golden_fibratus
//! ```

use rsigma_convert::backends::fibratus::FibratusBackend;
use rsigma_convert::convert_collection;
use rsigma_parser::parse_sigma_yaml;
use std::fs;
use std::path::Path;

fn run_golden(name: &str, format: &str) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/fibratus");
    let yaml_path = base.join(format!("{name}.yml"));
    let expected_path = base.join(format!("{name}.{format}.expected"));

    let yaml = fs::read_to_string(&yaml_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", yaml_path.display()));

    let collection = parse_sigma_yaml(&yaml)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", yaml_path.display()));
    let backend = FibratusBackend::new();
    let pipeline_path = base.join(format!("{name}.pipeline.yml"));
    let pipelines: Vec<_> = pipeline_path
        .exists()
        .then(|| {
            rsigma_eval::parse_pipeline_file(&pipeline_path)
                .unwrap_or_else(|e| panic!("failed to parse {}: {e}", pipeline_path.display()))
        })
        .into_iter()
        .collect();

    let output = convert_collection(&backend, &collection, &pipelines, format)
        .unwrap_or_else(|e| panic!("conversion failed for {name} ({format}): {e}"));
    assert!(
        output.errors.is_empty(),
        "\n\nper-rule errors for '{name}' ({format}):\n  {:#?}",
        output.errors
    );

    let actual = output
        .queries
        .iter()
        .flat_map(|r| r.queries.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    // Normalize CRLF so a Windows checkout of the fixtures still compares equal.
    let actual = actual.replace("\r\n", "\n");
    let actual = actual.trim_end();

    if std::env::var_os("RSIGMA_UPDATE_GOLDEN").is_some() {
        fs::write(&expected_path, format!("{actual}\n"))
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", expected_path.display()));
        return;
    }

    let expected = fs::read_to_string(&expected_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", expected_path.display()));
    let expected = expected.replace("\r\n", "\n");
    let expected = expected.trim_end();

    assert_eq!(
        actual, expected,
        "\n\nGolden mismatch for '{name}' ({format}):\n  actual:   {actual}\n  expected: {expected}\n"
    );
}

#[test]
fn golden_envelope_line_breaks() {
    run_golden("envelope_line_breaks", "default");
}

#[test]
fn golden_field_eq() {
    run_golden("field_eq", "expr");
}

#[test]
fn golden_cased() {
    run_golden("cased", "expr");
}

#[test]
fn golden_substring_ops() {
    run_golden("substring_ops", "expr");
}

#[test]
fn golden_wildcards() {
    run_golden("wildcards", "expr");
}

#[test]
fn golden_string_list_in() {
    run_golden("string_list_in", "expr");
}

#[test]
fn golden_multi_re() {
    run_golden("multi_re", "expr");
}

#[test]
fn golden_multi_cidr() {
    run_golden("multi_cidr", "expr");
}

#[test]
fn golden_single_re() {
    run_golden("single_re", "expr");
}

#[test]
fn golden_numeric_compare() {
    run_golden("numeric_compare", "expr");
}

#[test]
fn golden_exists_null() {
    run_golden("exists_null", "expr");
}

#[test]
fn golden_fieldref() {
    run_golden("fieldref", "expr");
}

#[test]
fn golden_fieldref_substr() {
    run_golden("fieldref_substr", "expr");
}

#[test]
fn golden_neq() {
    run_golden("neq", "expr");
}

#[test]
fn golden_and_or_not() {
    run_golden("and_or_not", "expr");
}

#[test]
fn golden_evt_name() {
    run_golden("evt_name", "expr");
}

#[test]
fn golden_all_modifier() {
    run_golden("all_modifier", "expr");
}

#[test]
fn golden_envelope_yaml() {
    run_golden("envelope", "default");
}

#[test]
fn golden_encodings() {
    run_golden("encodings", "expr");
}

#[test]
fn golden_large_integers() {
    run_golden("large_integers", "expr");
}

#[test]
fn golden_fieldref_lists() {
    run_golden("fieldref_lists", "expr");
}

#[test]
fn golden_list_fields() {
    run_golden("list_fields", "expr");
}

#[test]
fn golden_list_fields_foreach() {
    run_golden("list_fields_foreach", "expr");
}

#[test]
fn golden_expand_resolved() {
    run_golden("expand_resolved", "expr");
}

#[test]
fn golden_expand_wildcard() {
    run_golden("expand_wildcard", "expr");
}
