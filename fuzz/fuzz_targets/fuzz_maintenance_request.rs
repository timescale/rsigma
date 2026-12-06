//! Fuzz maintenance windows through the `POST /api/v1/maintenance` builder
//! and the maintenance file parser.
//!
//! The first byte picks the surface and the rest is the body. An API window
//! ends at most `max_maintenance_duration` from now and so does its schedule
//! duration, a file window always validates, and any overlap a window
//! reports lies inside both the queried interval and the window's own bounds.

#![no_main]

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rsigma_eval::{
    MAX_MAINTENANCE_REQUEST_BYTES, MaintenanceOrigin, MaintenanceRequest, MaintenanceWindow,
    parse_maintenance_file,
};

const NOW: i64 = 1_767_225_600;
const MAX: Duration = Duration::from_secs(720 * 3600);

/// Probe intervals around now, the window's bounds, and the extremes.
fn check_overlap(window: &MaintenanceWindow) {
    let mut points = vec![i64::MIN, NOW - 86_400, NOW, NOW + 86_400, i64::MAX];
    points.extend(window.starts_at);
    points.extend(window.ends_at);
    for &lo in &points {
        for &hi in &points {
            let Some((start, end)) = window.overlap(lo, hi) else {
                continue;
            };
            assert!(start <= end, "{window:?} [{lo}, {hi}] gave [{start}, {end}]");
            assert!(start <= hi && end >= lo, "{window:?} [{lo}, {hi}] gave [{start}, {end}]");
            if let Some(bound) = window.starts_at
                && window.schedule.is_some()
            {
                assert!(start >= bound, "{window:?} started before its series");
            }
            if let Some(bound) = window.ends_at {
                assert!(end <= bound, "{window:?} ended after its bounds");
            }
        }
    }
}

fn request(body: &str) {
    let Ok(mut request) = MaintenanceRequest::parse(body) else {
        return;
    };
    assert!(body.len() <= MAX_MAINTENANCE_REQUEST_BYTES);
    request.take_tenant();
    let Ok(window) = request.into_window(None, NOW, Some(MAX), || "api-fuzz".to_string()) else {
        return;
    };
    assert_eq!(window.origin, MaintenanceOrigin::Api);
    assert!(window.ends_at.unwrap().saturating_sub(NOW) <= MAX.as_secs() as i64);
    if let Some(schedule) = &window.schedule {
        assert!(schedule.duration_secs <= MAX.as_secs());
    }
    if window.validate().is_ok() {
        check_overlap(&window);
    }
}

fn file(text: &str) {
    let Ok(file) = parse_maintenance_file(text) else {
        return;
    };
    for window in &file.windows {
        assert_eq!(window.origin, MaintenanceOrigin::Static);
        window.validate().expect("a parsed file window validates");
        check_overlap(window);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    if mode % 2 == 0 {
        request(text);
    } else {
        file(text);
    }
});
