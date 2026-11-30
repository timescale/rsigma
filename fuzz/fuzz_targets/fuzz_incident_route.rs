#![no_main]

//! Fuzz the MCP daemon client's incident id check and route builder: an id
//! the check accepts always builds the incident and bundle routes it names
//! and nothing else, and any segment the builder accepts comes back as
//! exactly one path segment with the query unchanged, on the base's origin.
//!
//! The input is `<base path>\n<segment>\n<query value>`.
//!
//! The route module is std, `url`, and `percent-encoding` only, so it is
//! included here by source path.

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/rsigma-mcp/src/route.rs"]
mod route;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(3, '\n');
    let prefix = parts.next().unwrap_or_default();
    let segment = parts.next().unwrap_or_default();
    let value = parts.next().unwrap_or_default();

    let Ok(base) = url::Url::parse(&format!("http://127.0.0.1:9090/{prefix}")) else {
        return;
    };
    if base.query().is_some() || base.fragment().is_some() {
        return;
    }
    let mut trimmed = base.clone();
    trimmed.set_path(base.path().trim_end_matches('/'));
    let prefix_segments = route::decoded_segments(&trimmed);
    let check = |segments: &[&str], query: &[(&str, &str)]| {
        let Some(url) = route::route_url(&base, segments, query) else {
            return false;
        };
        let mut want = prefix_segments.clone();
        want.extend(segments.iter().map(|s| s.to_string()));
        assert_eq!(route::decoded_segments(&url), want, "{url}");
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let wanted: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(pairs, wanted, "{url}");
        assert!(url.fragment().is_none(), "{url}");
        assert_eq!(url.origin(), base.origin(), "{url}");
        true
    };

    if route::is_incident_id(segment) {
        assert!(check(&["api", "v1", "incidents", segment], &[]));
        assert!(check(
            &["api", "v1", "incidents", segment, "bundle"],
            &[("format", "markdown")]
        ));
    }
    let _ = check(&["api", "v1", "incidents", segment], &[("format", value)]);
});
