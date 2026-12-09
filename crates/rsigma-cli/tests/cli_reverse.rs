//! Integration tests for `rsigma rule reverse`.

use crate::common;

use common::rsigma;

#[test]
fn reverse_requires_a_logsource() {
    for extra in [None, Some("--logsource-product")] {
        let mut cmd = rsigma();
        cmd.args(["rule", "reverse", "--from", "lucene", "EventID:1"]);
        if let Some(flag) = extra {
            cmd.args([flag, ""]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("needs a logsource; pass --logsource-product"),
            "{stderr}"
        );
    }
}

#[test]
fn reverse_emits_the_given_logsource() {
    let out = rsigma()
        .args([
            "rule",
            "reverse",
            "--from",
            "lucene",
            "EventID:1",
            "--logsource-category",
            "process_creation",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("logsource:\n    category: process_creation"),
        "{stdout}"
    );
}

fn reverse_into(queries: &std::path::Path, output: &std::path::Path) -> std::process::Output {
    rsigma()
        .args([
            "rule",
            "reverse",
            "--logsource-product",
            "windows",
            "--file",
        ])
        .arg(queries)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn one_query_into_a_directory_writes_a_file_named_after_it() {
    let queries = tempfile::tempdir().unwrap();
    std::fs::write(queries.path().join("whoami.lucene"), "EventID:1").unwrap();
    let out = tempfile::tempdir().unwrap();

    let result = reverse_into(queries.path(), out.path());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let rule = std::fs::read_to_string(out.path().join("whoami.yml")).unwrap();
    assert!(rule.starts_with("title: whoami\n"), "{rule}");
}

#[test]
fn an_inline_query_into_a_directory_writes_rule_1() {
    let out = tempfile::tempdir().unwrap();
    let result = rsigma()
        .args([
            "rule",
            "reverse",
            "--logsource-product",
            "windows",
            "EventID:1",
            "-o",
        ])
        .arg(out.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let rule = std::fs::read_to_string(out.path().join("rule_1.yml")).unwrap();
    assert!(rule.contains("EventID: 1"), "{rule}");
}

#[test]
fn a_failed_query_is_reported_and_the_others_are_written() {
    for good in [&["a"][..], &["a", "b"]] {
        let queries = tempfile::tempdir().unwrap();
        for name in good {
            std::fs::write(queries.path().join(format!("{name}.lucene")), "EventID:1").unwrap();
        }
        std::fs::write(queries.path().join("broken.lucene"), "(EventID:1").unwrap();
        let out = tempfile::tempdir().unwrap();

        let result = reverse_into(queries.path(), out.path());
        assert_eq!(result.status.code(), Some(2), "{good:?}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("Error converting broken: query parse error"),
            "{good:?}: {stderr}"
        );
        let mut written: Vec<_> = std::fs::read_dir(out.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        written.sort();
        let expected: Vec<_> = good.iter().map(|name| format!("{name}.yml")).collect();
        assert_eq!(written, expected);
    }
}

#[test]
fn queries_into_a_file_write_one_bundle() {
    let queries = tempfile::tempdir().unwrap();
    std::fs::write(queries.path().join("a.lucene"), "EventID:1").unwrap();
    std::fs::write(queries.path().join("b.lucene"), "EventID:2").unwrap();
    let out = tempfile::tempdir().unwrap();
    let bundle = out.path().join("rules.yml");

    let result = reverse_into(queries.path(), &bundle);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let yaml = std::fs::read_to_string(&bundle).unwrap();
    assert_eq!(yaml.matches("\n---\n").count(), 1, "{yaml}");
    assert!(yaml.starts_with("title: a\n"), "{yaml}");
    assert!(yaml.contains("---\ntitle: b\n"), "{yaml}");
}
