//! Cost of neutralising output: terminal escapes for table and CSV cells and
//! JSON lines on a terminal, Markdown escapes for incident bundles, and the
//! audited-write rate limit. Each group pairs the escaper with the plain copy
//! the output path made before, on clean and hostile input.
//!
//! The modules are std-only and live in the CLI binary crate, so they are
//! included by source path (the `rsigma` crate has no library target).

use std::hint::black_box;
use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

#[path = "../src/daemon/audit_limit.rs"]
#[allow(dead_code)]
mod audit_limit;
#[path = "../src/output/escape.rs"]
#[allow(dead_code)]
mod escape;
#[path = "../src/output/markdown.rs"]
#[allow(dead_code)]
mod markdown;

/// A matched-fields detail cell like `engine eval` writes.
fn clean_cell() -> String {
    "CommandLine=C:\\Windows\\System32\\cmd.exe /c whoami /all, User=CORP\\alice, Image=C:\\Windows\\System32\\cmd.exe".repeat(2)
}

fn hostile_cell() -> String {
    "CommandLine=whoami \u{1b}[31mred\u{1b}[0m\nforged row\r\u{2028}\u{202e}".repeat(8)
}

/// A detection result line about 1 KiB long, as JSON.
fn json_line(value: &str) -> String {
    serde_json::json!({
        "rule_title": "Whoami execution",
        "rule_id": "00000000-0000-0000-0000-0000000000aa",
        "level": "high",
        "tags": ["attack.discovery", "attack.t1033"],
        "matched_selections": ["selection"],
        "matched_fields": [
            { "field": "CommandLine", "value": value },
            { "field": "Image", "value": "C:\\Windows\\System32\\whoami.exe" },
            { "field": "User", "value": "CORP\\alice" },
        ],
        "event": { "CommandLine": value, "ParentImage": "C:\\Windows\\explorer.exe", "ProcessId": 4242 },
    })
    .to_string()
}

fn terminal(c: &mut Criterion) {
    let mut group = c.benchmark_group("terminal_escape");
    for (name, cell) in [("clean", clean_cell()), ("hostile", hostile_cell())] {
        group.throughput(Throughput::Bytes(cell.len() as u64));
        group.bench_with_input(BenchmarkId::new("cell_copy", name), &cell, |b, cell| {
            b.iter(|| black_box(cell.clone()))
        });
        group.bench_with_input(BenchmarkId::new("cell_escape", name), &cell, |b, cell| {
            b.iter(|| black_box(escape::escape_controls(cell)))
        });
    }
    for (name, line) in [
        ("clean", json_line("cmd.exe /c whoami /all")),
        ("hostile", json_line("whoami \u{9b}2J\u{2028}\u{202e}txt")),
    ] {
        group.throughput(Throughput::Bytes(line.len() as u64));
        group.bench_with_input(BenchmarkId::new("json_copy", name), &line, |b, line| {
            b.iter(|| black_box(line.clone()))
        });
        group.bench_with_input(BenchmarkId::new("json_escape", name), &line, |b, line| {
            b.iter(|| black_box(escape::escape_json_for_terminal(line)))
        });
    }
    group.finish();
}

fn markdown(c: &mut Criterion) {
    let mut group = c.benchmark_group("markdown_escape");
    for (name, value) in [
        (
            "prose",
            "Detects whoami execution, a common discovery step on Windows hosts.",
        ),
        ("identifier", "match.CommandLine"),
        ("path", "C:\\Windows\\System32\\process_creation\\cmd.exe"),
        (
            "hostile",
            "# Owned\n[x](https://evil.example) ![i](y) <b>b</b> `t` *e* www.evil.example",
        ),
    ] {
        group.throughput(Throughput::Bytes(value.len() as u64));
        group.bench_with_input(BenchmarkId::new("copy", name), value, |b, v| {
            b.iter(|| black_box(v.to_string()))
        });
        group.bench_with_input(BenchmarkId::new("inline", name), value, |b, v| {
            b.iter(|| black_box(markdown::inline(v)))
        });
        group.bench_with_input(BenchmarkId::new("code_copy", name), value, |b, v| {
            b.iter(|| black_box(format!("`{v}`")))
        });
        group.bench_with_input(BenchmarkId::new("code", name), value, |b, v| {
            b.iter(|| black_box(markdown::code(v)))
        });
    }
    group.finish();
}

fn audit(c: &mut Criterion) {
    let mut group = c.benchmark_group("audit_rate_limit");
    let limiter = audit_limit::WriteLimiter::new(audit_limit::AuditRateLimit {
        requests: u32::MAX,
        per: Duration::from_secs(60),
    });
    let tokens: Vec<String> = (0..16).map(|i| format!("token-{i}")).collect();
    let now = Instant::now();
    let mut i = 0usize;
    group.bench_function("admit", |b| {
        b.iter(|| {
            i = i.wrapping_add(1);
            let token = &tokens[i % tokens.len()];
            black_box(limiter.admit(Some(token), Some("tenant-a"), now, 0))
        })
    });
    let refusing = audit_limit::WriteLimiter::new(audit_limit::AuditRateLimit {
        requests: 1,
        per: Duration::from_secs(3600),
    });
    let _ = refusing.admit(Some("flood"), None, now, 0);
    group.bench_function("refuse", |b| {
        b.iter(|| black_box(refusing.admit(Some("flood"), None, now, 0)))
    });
    group.finish();
}

criterion_group!(benches, terminal, markdown, audit);
criterion_main!(benches);
