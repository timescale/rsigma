//! Correlation engine benchmarks for rsigma-eval.
//!
//! Measures event_count and temporal correlation performance, end-to-end
//! throughput with mixed detection + correlation, state map pressure from
//! many unique group keys, percentile/median and distinct-value checks over
//! large windows, and chained correlations that carry events up the chain.

mod datagen;

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use rand::RngExt;
use rsigma_eval::{
    CorrelationConfig, CorrelationEngine, CorrelationEventMode, JsonEvent, ProcessResultExt,
};
use rsigma_parser::parse_sigma_yaml;

// ---------------------------------------------------------------------------
// Benchmark: event_count correlations
// ---------------------------------------------------------------------------

fn bench_correlation_event_count(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_event_count");
    group.sample_size(20);

    for n_corr in [5, 10, 20] {
        let yaml = datagen::gen_rules_with_event_count_correlations(20, n_corr);
        let collection = parse_sigma_yaml(&yaml).unwrap();
        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
        engine.add_collection(&collection).unwrap();

        let event_values = datagen::gen_event_values(1_000);
        let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

        group.throughput(criterion::Throughput::Elements(1_000));

        group.bench_with_input(
            BenchmarkId::new("corr_rules", n_corr),
            &events,
            |b, events| {
                b.iter_with_setup(
                    || {
                        // Reset engine state each iteration
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for (i, event) in events.iter().enumerate() {
                            let result =
                                engine.process_event_at(black_box(event), base_ts + i as i64);
                            black_box(&result);
                        }
                    },
                );
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: temporal correlations
// ---------------------------------------------------------------------------

fn bench_correlation_temporal(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_temporal");
    group.sample_size(20);

    for n_corr in [3, 5, 10] {
        let yaml = datagen::gen_rules_with_temporal_correlations(10, n_corr);
        let collection = parse_sigma_yaml(&yaml).unwrap();

        let event_values = datagen::gen_event_values(1_000);
        let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

        group.throughput(criterion::Throughput::Elements(1_000));

        group.bench_with_input(
            BenchmarkId::new("corr_rules", n_corr),
            &events,
            |b, events| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for (i, event) in events.iter().enumerate() {
                            let result =
                                engine.process_event_at(black_box(event), base_ts + i as i64);
                            black_box(&result);
                        }
                    },
                );
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: end-to-end throughput (detection + correlation)
// ---------------------------------------------------------------------------

fn bench_correlation_throughput(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_throughput");
    group.sample_size(10);

    let yaml = datagen::gen_rules_with_event_count_correlations(50, 10);
    let collection = parse_sigma_yaml(&yaml).unwrap();

    for n_events in [10_000, 100_000] {
        let event_values = datagen::gen_event_values(n_events);
        let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

        group.throughput(criterion::Throughput::Elements(n_events as u64));

        group.bench_with_input(
            BenchmarkId::new("events", n_events),
            &events,
            |b, events| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        let mut det_total = 0usize;
                        let mut corr_total = 0usize;
                        for (i, event) in events.iter().enumerate() {
                            let result =
                                engine.process_event_at(black_box(event), base_ts + i as i64);
                            det_total += result.detection_count();
                            corr_total += result.correlation_count();
                        }
                        black_box((det_total, corr_total));
                    },
                );
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: batch correlation (process_batch vs sequential process_event_at)
// ---------------------------------------------------------------------------

fn bench_correlation_batch(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_batch");
    group.sample_size(10);

    let yaml = datagen::gen_rules_with_event_count_correlations(50, 10);
    let collection = parse_sigma_yaml(&yaml).unwrap();

    let n_events = 10_000;
    let event_values = datagen::gen_event_values(n_events);
    let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

    group.throughput(criterion::Throughput::Elements(n_events as u64));

    // Sequential: loop calling process_event_at per event
    group.bench_with_input(
        BenchmarkId::new("mode", "sequential"),
        &events,
        |b, events| {
            b.iter_with_setup(
                || {
                    let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                    engine.add_collection(&collection).unwrap();
                    engine
                },
                |mut engine| {
                    let base_ts = 1_000_000i64;
                    for (i, event) in events.iter().enumerate() {
                        let result = engine.process_event_at(black_box(event), base_ts + i as i64);
                        black_box(&result);
                    }
                },
            );
        },
    );

    // Batch: process_batch (parallel detection + sequential correlation)
    group.bench_with_input(BenchmarkId::new("mode", "batch"), &events, |b, events| {
        b.iter_with_setup(
            || {
                let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                engine.add_collection(&collection).unwrap();
                engine
            },
            |mut engine| {
                let refs: Vec<&JsonEvent> = events.iter().collect();
                let results = engine.process_batch(black_box(&refs));
                black_box(results);
            },
        );
    });

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: state pressure (many unique group keys)
// ---------------------------------------------------------------------------

fn bench_correlation_state_pressure(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_state_pressure");
    group.sample_size(10);

    // Use a single event_count correlation with group-by User
    // but generate events with many unique user names.
    let yaml = r#"
title: Base Rule
id: bench-base-001
logsource:
    product: windows
detection:
    selection:
        EventType: 'process_create'
    condition: selection
level: low
---
title: State Pressure Corr
id: corr-pressure-001
correlation:
    type: event_count
    rules:
        - bench-base-001
    group-by:
        - User
    timespan: 3600s
    condition:
        gte: 3
level: high
"#;
    let collection = parse_sigma_yaml(yaml).unwrap();

    for n_unique_keys in [1_000, 10_000, 50_000] {
        // Generate events with unique user names to create many group keys
        let mut rng = datagen::rng();
        let event_values: Vec<serde_json::Value> = (0..n_unique_keys)
            .map(|i| {
                serde_json::json!({
                    "EventType": "process_create",
                    "User": format!("user_{:06}", i),
                    "CommandLine": "whoami",
                    "Image": datagen::IMAGE_PATHS[rng.random_range(0..datagen::IMAGE_PATHS.len())],
                })
            })
            .collect();
        let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

        group.throughput(criterion::Throughput::Elements(n_unique_keys as u64));

        group.bench_with_input(
            BenchmarkId::new("unique_keys", n_unique_keys),
            &events,
            |b, events| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for (i, event) in events.iter().enumerate() {
                            let result =
                                engine.process_event_at(black_box(event), base_ts + i as i64);
                            black_box(&result);
                        }
                        black_box(engine.state_count());
                    },
                );
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: window modes (sliding vs tumbling vs session)
// ---------------------------------------------------------------------------

fn bench_correlation_window_modes(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_window_modes");
    group.sample_size(20);

    // Identical workload for all three modes: 10k events spread over 1k
    // group keys, one event per group per 10s tick, 1h window. The session
    // gap (10m) exceeds the tick interval so sessions stay open until the
    // timespan cap, matching the sliding window's retention.
    let yaml_for = |window_block: &str| {
        format!(
            r#"
title: Base Rule
id: bench-base-001
logsource:
    product: windows
detection:
    selection:
        EventType: 'process_create'
    condition: selection
level: low
---
title: Window Mode Corr
id: corr-window-001
correlation:
    type: event_count
    rules:
        - bench-base-001
    group-by:
        - User
    timespan: 3600s
{window_block}    condition:
        gte: 1000000
level: high
"#
        )
    };

    let n_events = 10_000usize;
    let n_groups = 1_000usize;
    let event_values: Vec<serde_json::Value> = (0..n_groups)
        .map(|g| {
            serde_json::json!({
                "EventType": "process_create",
                "User": format!("user_{g:04}"),
                "CommandLine": "whoami",
            })
        })
        .collect();
    let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

    for (mode, window_block) in [
        ("sliding", ""),
        ("tumbling", "    window: tumbling\n"),
        ("session", "    window: session\n    gap: 600s\n"),
    ] {
        let yaml = yaml_for(window_block);
        let collection = parse_sigma_yaml(&yaml).unwrap();

        group.throughput(criterion::Throughput::Elements(n_events as u64));

        group.bench_with_input(BenchmarkId::new("mode", mode), &events, |b, events| {
            b.iter_with_setup(
                || {
                    let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                    engine.add_collection(&collection).unwrap();
                    engine
                },
                |mut engine| {
                    let base_ts = 1_000_000i64;
                    for i in 0..n_events {
                        let event = &events[i % n_groups];
                        // One event per group per 10s tick.
                        let ts = base_ts + (i / n_groups) as i64 * 10;
                        let result = engine.process_event_at(black_box(event), ts);
                        black_box(&result);
                    }
                },
            );
        });
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: percentile and median over large windows
// ---------------------------------------------------------------------------

fn bench_correlation_numeric_window(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_numeric_window");
    group.sample_size(20);

    // One group fed one event per second into a sliding window of `size`
    // seconds, so after the warm-up every measured event is checked against
    // a full window of `size` values.
    let yaml_for = |corr_type: &str, size: usize| {
        format!(
            r#"
title: Latency Sample
id: bench-latency-001
logsource:
    product: web
detection:
    selection:
        EventType: 'request'
    condition: selection
level: low
---
title: Latency Window
id: corr-latency-001
correlation:
    type: {corr_type}
    rules:
        - bench-latency-001
    group-by:
        - Host
    timespan: {size}s
    condition:
        field: latency
        percentile: 95
        gte: 1000000000
level: high
"#
        )
    };

    let n_events = 1_000usize;
    let mut rng = datagen::rng();
    let event_values: Vec<serde_json::Value> = (0..n_events)
        .map(|_| {
            serde_json::json!({
                "EventType": "request",
                "Host": "web-01",
                "latency": rng.random_range(0.0..5_000.0),
            })
        })
        .collect();
    let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

    for corr_type in ["value_percentile", "value_median"] {
        for size in [1_000usize, 5_000] {
            let collection = parse_sigma_yaml(&yaml_for(corr_type, size)).unwrap();
            let mut engine = CorrelationEngine::new(CorrelationConfig::default());
            engine.add_collection(&collection).unwrap();
            let mut ts = 1_000_000i64;
            for i in 0..size {
                let _ = engine.process_event_at(&events[i % n_events], ts);
                ts += 1;
            }

            group.throughput(criterion::Throughput::Elements(n_events as u64));
            group.bench_with_input(BenchmarkId::new(corr_type, size), &events, |b, events| {
                b.iter(|| {
                    for event in events {
                        let result = engine.process_event_at(black_box(event), ts);
                        black_box(&result);
                        ts += 1;
                    }
                });
            });
        }
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: value_count over large windows
// ---------------------------------------------------------------------------

fn bench_correlation_value_count_window(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_value_count_window");
    group.sample_size(20);

    // One group fed one event per second into a sliding window of `size`
    // seconds, after a warm-up that fills the window. `distinct` events each
    // carry a new user; `repeated` events cycle through ten users.
    let yaml = |size: usize| {
        format!(
            r#"
title: Login
id: bench-login-001
logsource:
    product: auth
detection:
    selection:
        EventType: 'login'
    condition: selection
level: low
---
title: Password Spray
id: corr-spray-001
correlation:
    type: value_count
    rules:
        - bench-login-001
    group-by:
        - Host
    timespan: {size}s
    condition:
        field: User
        gte: 1000000
level: high
"#
        )
    };

    let n_events = 1_000usize;
    for (label, distinct) in [("distinct", true), ("repeated", false)] {
        for size in [1_000usize, 5_000] {
            let user = |i: usize| {
                if distinct {
                    format!("user{i}")
                } else {
                    format!("user{}", i % 10)
                }
            };
            let event = |i: usize| serde_json::json!({"EventType": "login", "Host": "dc-01", "User": user(i)});
            let collection = parse_sigma_yaml(&yaml(size)).unwrap();
            let mut engine = CorrelationEngine::new(CorrelationConfig::default());
            engine.add_collection(&collection).unwrap();
            let mut ts = 1_000_000i64;
            for i in 0..size {
                let _ = engine.process_event_at(&JsonEvent::owned(event(i)), ts);
                ts += 1;
            }
            let event_values: Vec<serde_json::Value> = (size..size + n_events).map(event).collect();
            let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

            group.throughput(criterion::Throughput::Elements(n_events as u64));
            group.bench_with_input(BenchmarkId::new(label, size), &events, |b, events| {
                b.iter(|| {
                    for event in events {
                        let result = engine.process_event_at(black_box(event), ts);
                        black_box(&result);
                        ts += 1;
                    }
                });
            });
        }
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: tenant-keyed correlation state
// ---------------------------------------------------------------------------

fn bench_correlation_tenants(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_tenants");
    group.sample_size(10);

    let yaml = datagen::gen_rules_with_event_count_correlations(20, 5);
    let collection = parse_sigma_yaml(&yaml).unwrap();
    let event_values = datagen::gen_event_values(1_000);
    let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

    for n_tenants in [1usize, 100, 1_000] {
        let tenants: Vec<Option<rsigma_eval::TenantId>> = (0..events.len())
            .map(|i| Some(rsigma_eval::TenantId::new(&format!("t{}", i % n_tenants)).unwrap()))
            .collect();
        group.throughput(criterion::Throughput::Elements(events.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("tenants", n_tenants),
            &tenants,
            |b, tenants| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let refs: Vec<&JsonEvent> = events.iter().collect();
                        let results =
                            engine.process_batch_for_tenants(black_box(&refs), black_box(tenants));
                        black_box(results);
                    },
                );
            },
        );
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: chained correlations with event retention
// ---------------------------------------------------------------------------

fn bench_correlation_chained_events(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_chained_events");
    group.sample_size(20);

    let yaml = datagen::gen_rules_with_chained_correlations(10);
    let collection = parse_sigma_yaml(&yaml).unwrap();

    let event_values = datagen::gen_event_values(1_000);
    let events: Vec<JsonEvent> = event_values.iter().map(JsonEvent::borrow).collect();

    group.throughput(criterion::Throughput::Elements(1_000));

    for (label, mode) in [
        ("none", CorrelationEventMode::None),
        ("refs", CorrelationEventMode::Refs),
        ("full", CorrelationEventMode::Full),
    ] {
        let config = CorrelationConfig {
            correlation_event_mode: mode,
            ..CorrelationConfig::default()
        };

        group.bench_with_input(BenchmarkId::new("mode", label), &events, |b, events| {
            b.iter_with_setup(
                || {
                    let mut engine = CorrelationEngine::new(config.clone());
                    engine.add_collection(&collection).unwrap();
                    engine
                },
                |mut engine| {
                    let base_ts = 1_000_000i64;
                    for (i, event) in events.iter().enumerate() {
                        let result = engine.process_event_at(black_box(event), base_ts + i as i64);
                        black_box(&result);
                    }
                },
            );
        });
    }

    group.finish();
}

// ---------------------------------------------------------------------------
// Benchmark: absence obligations and deadline firing
// ---------------------------------------------------------------------------

fn absence_rules_yaml(timespan: &str, deadman: bool) -> String {
    let (corr_type, condition) = if deadman {
        ("temporal", "    condition: not a-rule\n".to_string())
    } else {
        (
            "temporal_ordered",
            "    condition: a-rule and not b-rule\n".to_string(),
        )
    };
    format!(
        r#"
title: A
id: a-rule
logsource:
    category: test
detection:
    selection:
        Action: a
    condition: selection
---
title: B
id: b-rule
logsource:
    category: test
detection:
    selection:
        Action: b
    condition: selection
---
title: C
id: c-rule
logsource:
    category: test
detection:
    selection:
        Action: c
    condition: selection
---
title: Absence Bench
correlation:
    type: {corr_type}
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: {timespan}
{condition}"#
    )
}

/// An ordered absence over `a-rule` on product `alpha` and `b-rule` on
/// product `beta`, so the negated rule has a source clock of its own.
fn sourced_absence_yaml(attributes: &str) -> String {
    format!(
        r#"
title: A
id: a-rule
logsource:
    product: alpha
detection:
    selection:
        Action: a
    condition: selection
---
title: B
id: b-rule
logsource:
    product: beta
detection:
    selection:
        Action: b
    condition: selection
---
title: Absence Bench
name: missing
correlation:
    type: temporal_ordered
    rules: [a-rule, b-rule]
    group-by: [User]
    timespan: 60s
    condition: a-rule and not b-rule
{attributes}"#
    )
}

fn sourced_engine(
    collection: &rsigma_parser::SigmaCollection,
    extractor: bool,
) -> CorrelationEngine {
    let mut engine = if extractor {
        CorrelationEngine::with_logsource_extractor(
            CorrelationConfig::default(),
            rsigma_eval::LogSourceExtractor::new(),
        )
    } else {
        CorrelationEngine::new(CorrelationConfig::default())
    };
    engine.add_collection(collection).unwrap();
    engine
}

fn bench_correlation_absence(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_absence");
    group.sample_size(10);

    for n_groups in [1_000usize, 10_000] {
        let yaml = absence_rules_yaml("24h", false);
        let collection = parse_sigma_yaml(&yaml).unwrap();

        group.throughput(criterion::Throughput::Elements((n_groups * 2) as u64));
        group.bench_with_input(
            BenchmarkId::new("obligation_churn", n_groups),
            &n_groups,
            |b, &n_groups| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for i in 0..n_groups {
                            let ts = base_ts + i as i64;
                            let user = format!("user_{i:06}");
                            let a = serde_json::json!({"Action": "a", "User": user});
                            let b = serde_json::json!({"Action": "b", "User": user});
                            let _ = engine
                                .process_event_at(black_box(&JsonEvent::borrow(&a)), black_box(ts));
                            let _ = engine
                                .process_event_at(black_box(&JsonEvent::borrow(&b)), black_box(ts));
                        }
                        black_box(engine.absence_pending());
                    },
                );
            },
        );

        for (max_lag, extractor) in [("0s", true), ("10m", true), ("10m", false)] {
            let collection = parse_sigma_yaml(&sourced_absence_yaml(&format!(
                "rsigma.absence_max_lag: {max_lag}\n"
            )))
            .unwrap();
            let name = if extractor {
                format!("source_clocks_lag_{max_lag}")
            } else {
                format!("source_clocks_lag_{max_lag}_no_extractor")
            };
            group.throughput(criterion::Throughput::Elements(n_groups as u64));
            group.bench_with_input(BenchmarkId::new(name, n_groups), &n_groups, |b, &n_groups| {
                b.iter_with_setup(
                    || sourced_engine(&collection, extractor),
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for i in 0..n_groups {
                            let user = format!("user_{i:06}");
                            let a = serde_json::json!({"Action": "a", "User": user, "product": "alpha"});
                            let b = serde_json::json!({"Action": "b", "User": user, "product": "beta"});
                            let ts = base_ts + i as i64;
                            let _ = engine.process_event_at(&JsonEvent::borrow(&a), ts);
                            let _ = engine.process_event_at(&JsonEvent::borrow(&b), ts);
                        }
                        black_box(engine.source_clocks(None).len());
                    },
                );
            });
        }

        // The negated source runs five minutes behind, so every obligation
        // waits for it and fires through the source gate as it catches up.
        let lagging =
            parse_sigma_yaml(&sourced_absence_yaml("rsigma.absence_max_lag: 10m\n")).unwrap();
        group.throughput(criterion::Throughput::Elements(n_groups as u64));
        group.bench_with_input(
            BenchmarkId::new("lagging_source", n_groups),
            &n_groups,
            |b, &n_groups| {
                b.iter_with_setup(
                    || sourced_engine(&lagging, true),
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        let mut fired = 0;
                        for i in 0..n_groups {
                            let ts = base_ts + i as i64;
                            let a = serde_json::json!({"Action": "a", "User": format!("user_{i:06}"), "product": "alpha"});
                            let b = serde_json::json!({"Action": "b", "User": "probe", "product": "beta"});
                            fired += engine.process_event_at(&JsonEvent::borrow(&a), ts).len();
                            fired += engine
                                .process_event_at(&JsonEvent::borrow(&b), ts - 300)
                                .len();
                        }
                        black_box(fired);
                    },
                );
            },
        );

        // Obligations held behind a stalled negated source; one event on that
        // source moves its clock past every deadline and fires them all.
        let catch_up =
            parse_sigma_yaml(&sourced_absence_yaml("rsigma.absence_max_lag: 24h\n")).unwrap();
        group.throughput(criterion::Throughput::Elements(n_groups as u64));
        group.bench_with_input(
            BenchmarkId::new("source_gate_catch_up", n_groups),
            &n_groups,
            |b, &n_groups| {
                b.iter_with_setup(
                    || {
                        let mut engine = sourced_engine(&catch_up, true);
                        let base_ts = 1_000_000i64;
                        let b = serde_json::json!({"Action": "b", "User": "probe", "product": "beta"});
                        let _ = engine.process_event_at(&JsonEvent::borrow(&b), base_ts - 1);
                        for i in 0..n_groups {
                            let a = serde_json::json!({"Action": "a", "User": format!("user_{i:06}"), "product": "alpha"});
                            let _ = engine.process_event_at(&JsonEvent::borrow(&a), base_ts + i as i64);
                        }
                        assert_eq!(engine.absence_pending(), n_groups);
                        (engine, base_ts + n_groups as i64 + 120)
                    },
                    |(mut engine, caught_up)| {
                        let b = serde_json::json!({"Action": "b", "User": "probe", "product": "beta"});
                        let fired = engine.process_event_at(&JsonEvent::borrow(&b), caught_up);
                        assert_eq!(
                            fired.iter().filter(|r| r.as_correlation().is_some()).count(),
                            n_groups
                        );
                        black_box(fired.len());
                    },
                );
            },
        );

        // Every fired alert feeds a parent and is then retracted by a late
        // negated hit, which withdraws the parent's hit as well.
        let chained = parse_sigma_yaml(&format!(
            "{}rsigma.absence_retract: 24h\n---\ntitle: Parent\ncorrelation:\n    type: event_count\n    rules: [missing]\n    group-by: [User]\n    timespan: 1h\n    condition:\n        gte: 1\n",
            sourced_absence_yaml("")
        ))
        .unwrap();
        group.throughput(criterion::Throughput::Elements(n_groups as u64));
        group.bench_with_input(
            BenchmarkId::new("chained_retraction", n_groups),
            &n_groups,
            |b, &n_groups| {
                b.iter_with_setup(
                    || {
                        let mut engine = sourced_engine(&chained, false);
                        let base_ts = 1_000_000i64;
                        for i in 0..n_groups {
                            let a =
                                serde_json::json!({"Action": "a", "User": format!("user_{i:06}")});
                            let _ =
                                engine.process_event_at(&JsonEvent::borrow(&a), base_ts + i as i64);
                        }
                        let fired = engine.advance_clock(None, base_ts + n_groups as i64 + 61);
                        assert!(!fired.is_empty());
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        let mut retracted = 0;
                        for i in 0..n_groups {
                            let b =
                                serde_json::json!({"Action": "b", "User": format!("user_{i:06}")});
                            retracted += engine
                                .process_event_at(&JsonEvent::borrow(&b), base_ts + i as i64 + 1)
                                .len();
                        }
                        assert_eq!(engine.take_absence_counters().retracted, n_groups as u64);
                        black_box(retracted);
                    },
                );
            },
        );

        group.throughput(criterion::Throughput::Elements(n_groups as u64));
        group.bench_with_input(
            BenchmarkId::new("deadline_firing", n_groups),
            &n_groups,
            |b, &n_groups| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                        engine.add_collection(&collection).unwrap();
                        let base_ts = 1_000_000i64;
                        for i in 0..n_groups {
                            let user = format!("user_{i:06}");
                            let a = serde_json::json!({"Action": "a", "User": user});
                            let _ =
                                engine.process_event_at(&JsonEvent::borrow(&a), base_ts + i as i64);
                        }
                        (engine, base_ts + n_groups as i64 + 86_401)
                    },
                    |(mut engine, deadline)| {
                        let fired = engine.advance_clock(None, deadline);
                        black_box(fired.len());
                    },
                );
            },
        );
    }

    // Steady-state events for a set that contains an absence rule but never
    // matches it: measures the per-event clock check.
    let yaml = absence_rules_yaml("60s", false);
    let collection = parse_sigma_yaml(&yaml).unwrap();
    let n_events = 100_000usize;
    let values: Vec<serde_json::Value> = (0..n_events)
        .map(|i| serde_json::json!({"Action": "c", "User": format!("user_{:06}", i % 1000)}))
        .collect();
    let events: Vec<JsonEvent> = values.iter().map(JsonEvent::borrow).collect();
    group.throughput(criterion::Throughput::Elements(n_events as u64));
    group.bench_with_input(
        BenchmarkId::new("steady_state", n_events),
        &events,
        |b, events| {
            b.iter_with_setup(
                || {
                    let mut engine = CorrelationEngine::new(CorrelationConfig::default());
                    engine.add_collection(&collection).unwrap();
                    engine
                },
                |mut engine| {
                    let base_ts = 1_000_000i64;
                    for (i, event) in events.iter().enumerate() {
                        let result = engine.process_event_at(black_box(event), base_ts + i as i64);
                        black_box(&result);
                    }
                },
            );
        },
    );

    group.finish();
}

// ---------------------------------------------------------------------------
// Criterion harness
// ---------------------------------------------------------------------------

fn bench_correlation_reorder(c: &mut Criterion) {
    let mut group = c.benchmark_group("correlation_reorder");
    group.sample_size(10);
    let yaml = absence_rules_yaml("24h", false);
    let collection = parse_sigma_yaml(&yaml).unwrap();
    for window in [0u64, 10, 30] {
        group.bench_with_input(
            BenchmarkId::new("window_secs", window),
            &window,
            |b, &window| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig {
                            reorder_window: window,
                            max_reorder_events: 100_000,
                            ..CorrelationConfig::default()
                        });
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for i in 0..1_000i64 {
                            let user = format!("user_{:06}", i % 100);
                            let a = serde_json::json!({"Action": "a", "User": user});
                            let _ = engine.process_event_at(&JsonEvent::borrow(&a), base_ts + i);
                        }
                        black_box(engine.reorder_held());
                    },
                );
            },
        );
        // Each block of 30 seconds arrives in a fixed shuffled order.
        group.bench_with_input(
            BenchmarkId::new("shuffled_window_secs", window),
            &window,
            |b, &window| {
                b.iter_with_setup(
                    || {
                        let mut engine = CorrelationEngine::new(CorrelationConfig {
                            reorder_window: window,
                            max_reorder_events: 100_000,
                            ..CorrelationConfig::default()
                        });
                        engine.add_collection(&collection).unwrap();
                        engine
                    },
                    |mut engine| {
                        let base_ts = 1_000_000i64;
                        for i in 0..1_000i64 {
                            let ts = base_ts + i / 30 * 30 + i * 7 % 30;
                            let user = format!("user_{:06}", i % 100);
                            let a = serde_json::json!({"Action": "a", "User": user});
                            let _ = engine.process_event_at(&JsonEvent::borrow(&a), ts);
                        }
                        black_box(engine.reorder_held());
                    },
                );
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_correlation_event_count,
    bench_correlation_temporal,
    bench_correlation_throughput,
    bench_correlation_batch,
    bench_correlation_state_pressure,
    bench_correlation_window_modes,
    bench_correlation_numeric_window,
    bench_correlation_value_count_window,
    bench_correlation_tenants,
    bench_correlation_chained_events,
    bench_correlation_absence,
    bench_correlation_reorder,
);
criterion_main!(benches);
