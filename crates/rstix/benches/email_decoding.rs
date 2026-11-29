//! RFC 2047 decoding of `email-message` headers and STIX feed parsing.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rstix::model::Bundle;
use rstix::model::sco::EmailMessage;

/// Headers seen in real mail: Latin-1 and UTF-8, Q and B, adjacent words,
/// ISO-2022-JP, and plain text.
const HEADERS: &[&str] = &[
    "=?ISO-8859-1?Q?Andr=E9?= Pirard <PIRARD@vm1.ulg.ac.be>",
    "=?UTF-8?B?8J+UpSBVcmdlbnQ6IGludm9pY2Ugb3ZlcmR1ZQ==?=",
    "=?UTF-8?Q?Re=3A_Quarterly_r=C3=A9sum=C3=A9?= =?UTF-8?Q?_draft?=",
    "=?iso-2022-jp?B?GyRCJUYlOSVIGyhC?=",
    "from mx.example.net (=?UTF-8?Q?m=C3=BCnchen?= relay) by mail.example.org",
    "Plain subject, no encoded words",
];

/// The longest string a default parse accepts.
const MAX_STRING: usize = 1_048_576;

fn message(subject: &str) -> EmailMessage {
    serde_json::from_value(serde_json::json!({
        "type": "email-message",
        "spec_version": "2.1",
        "id": "email-message--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061",
        "is_multipart": false,
        "subject": subject,
    }))
    .expect("email-message")
}

fn bench_decoding(c: &mut Criterion) {
    let mut group = c.benchmark_group("rfc2047_decode");
    let normal: Vec<EmailMessage> = HEADERS.iter().map(|header| message(header)).collect();
    let normal_bytes: usize = HEADERS.iter().map(|header| header.len()).sum();
    group.throughput(Throughput::Bytes(normal_bytes as u64));
    group.bench_function("normal_headers", |b| {
        b.iter(|| {
            for message in &normal {
                let mut message = message.clone();
                message.decode_encoded_words();
                black_box(message);
            }
        });
    });

    group.sample_size(10);
    for (name, unit) in [("unclosed", "=?a?b?x"), ("open_markers", "=?=?")] {
        for len in [64 * 1024, MAX_STRING] {
            let header = unit.repeat(len / unit.len());
            let adversarial = message(&header);
            group.throughput(Throughput::Bytes(header.len() as u64));
            group.bench_with_input(BenchmarkId::new(name, len), &adversarial, |b, message| {
                b.iter(|| {
                    let mut message = message.clone();
                    message.decode_encoded_words();
                    black_box(message);
                });
            });
        }
    }
    group.finish();
}

/// A feed bundle of `indicators` indicators and `messages` email messages
/// whose headers carry encoded-words.
fn feed(indicators: usize, messages: usize) -> String {
    let mut objects = Vec::with_capacity(indicators + messages);
    for n in 0..indicators {
        objects.push(format!(
            r#"{{"type":"indicator","spec_version":"2.1","id":"indicator--00000000-0000-4000-8000-{n:012x}","created":"2024-01-01T00:00:00.000Z","modified":"2024-01-01T00:00:00.000Z","name":"feed {n}","pattern":"[ipv4-addr:value = '10.{}.{}.{}']","pattern_type":"stix","valid_from":"2024-01-01T00:00:00.000Z","indicator_types":["malicious-activity"],"confidence":80}}"#,
            n >> 16 & 255,
            n >> 8 & 255,
            n & 255
        ));
    }
    for n in 0..messages {
        let header = HEADERS[n % HEADERS.len()];
        objects.push(
            serde_json::json!({
                "type": "email-message",
                "spec_version": "2.1",
                "id": format!("email-message--00000000-0000-4000-9000-{n:012x}"),
                "is_multipart": false,
                "subject": header,
                "received_lines": [header],
                "additional_header_fields": { "X-Original-Subject": [header] },
            })
            .to_string(),
        );
    }
    format!(
        r#"{{"type":"bundle","id":"bundle--00000000-0000-4000-8000-000000000001","objects":[{}]}}"#,
        objects.join(",")
    )
}

fn bench_feed(c: &mut Criterion) {
    let mut group = c.benchmark_group("stix_feed_parse");
    group.sample_size(10);
    for (indicators, messages) in [(1_000usize, 100usize), (10_000, 1_000)] {
        let raw = feed(indicators, messages);
        group.throughput(Throughput::Bytes(raw.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("indicators_and_messages", indicators + messages),
            &raw,
            |b, raw| b.iter(|| black_box(Bundle::parse(black_box(raw)).expect("bundle"))),
        );
    }
    group.finish();
}

criterion_group!(benches, bench_decoding, bench_feed);
criterion_main!(benches);
