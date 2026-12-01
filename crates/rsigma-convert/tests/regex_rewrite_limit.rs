//! Every backend that rewrites counted regex repetitions for its engine
//! refuses a rule whose rewrite would expand past 64 KiB, instead of
//! building it, and keeps converting the patterns it rewrote before.

use rsigma_convert::backend::Backend;
use rsigma_convert::backends::fibratus::FibratusBackend;
use rsigma_convert::backends::lynxdb::LynxDbBackend;
use rsigma_convert::backends::postgres::PostgresBackend;
use rsigma_convert::{ConvertError, convert_collection};

fn backends() -> [(&'static str, Box<dyn Backend>); 3] {
    [
        ("postgres", Box::new(PostgresBackend::new())),
        ("lynxdb", Box::new(LynxDbBackend::new())),
        ("fibratus", Box::new(FibratusBackend::new())),
    ]
}

/// Convert a rule matching `pattern` on a field each backend knows, and
/// return its error, if any.
fn convert(backend: &dyn Backend, pattern: &str) -> Option<ConvertError> {
    let yaml = format!(
        "title: regex\nlogsource: {{category: process_creation, product: windows}}\n\
         detection:\n  sel:\n    Image|re: '{pattern}'\n  condition: sel\n"
    );
    let collection = rsigma_parser::parse_sigma_yaml(&yaml).unwrap();
    let mut output = convert_collection(backend, &collection, &[], "default").unwrap();
    output.errors.pop().map(|(_, e)| e)
}

#[test]
fn repetitions_expanding_past_64_kib_are_refused() {
    let max = u32::MAX;
    // PostgreSQL nests counts instead of repeating text, so a huge count
    // fails on the product of the nested counts, which it would refuse.
    for (pattern, postgres) in [
        (format!("^(?:a{{1000}}){{{max}}}$"), "product passes 65536"),
        (
            format!("(?:(?:(?:a{{{max}}}){{{max}}}){{{max}}}){{{max}}}"),
            "product passes 65536",
        ),
        (
            format!("(?:{}){{1001}}", "x".repeat(40 * 1024)),
            "expands beyond 64 KiB",
        ),
    ] {
        for (name, backend) in backends() {
            let expected = if name == "postgres" {
                postgres
            } else {
                "expands beyond 64 KiB"
            };
            match convert(backend.as_ref(), &pattern) {
                Some(ConvertError::Regex(message)) => {
                    assert!(message.contains(expected), "{name}: {message}")
                }
                other => panic!("{name}: expected a regex error, got {other:?}"),
            }
        }
    }
}

#[test]
fn long_repetitions_still_convert() {
    for pattern in [".{1000,}", r"\\[^\\]{1,256}$", "^d{1001,1002}$"] {
        for (name, backend) in backends() {
            assert!(
                convert(backend.as_ref(), pattern).is_none(),
                "{name}: {pattern}"
            );
        }
    }
}
