//! Daemon API routes built from fixed segments, and the incident ids that
//! may name one.
//!
//! Uses only `std`, `url`, and `percent-encoding`, so the fuzz targets include
//! it by path.

use url::Url;

/// Longest incident id accepted.
pub(crate) const MAX_INCIDENT_ID_LEN: usize = 128;

/// Whether `id` is made of the characters a daemon incident id uses: 1 to
/// [`MAX_INCIDENT_ID_LEN`] ASCII letters, digits, `_`, and `-`.
pub(crate) fn is_incident_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_INCIDENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The URL for a route: `base`'s path followed by `segments`, each
/// percent-encoded as one segment, then `query`. Parsed back and refused
/// (`None`) unless it names exactly that route on `base`'s origin, so no
/// segment can reach another route or add a query.
pub(crate) fn route_url(base: &Url, segments: &[&str], query: &[(&str, &str)]) -> Option<Url> {
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return None;
    }
    let mut url = base.clone();
    let trimmed = url.path().trim_end_matches('/').to_string();
    url.set_path(&trimmed);
    let mut expected = decoded_segments(&url);
    {
        let mut path = url.path_segments_mut().ok()?;
        for segment in segments {
            path.push(segment);
            expected.push((*segment).to_string());
        }
    }
    url.set_query(None);
    url.set_fragment(None);
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    let reparsed = Url::parse(url.as_str()).ok()?;
    let pairs: Vec<(String, String)> = reparsed.query_pairs().into_owned().collect();
    let wanted: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let same = decoded_segments(&reparsed) == expected
        && pairs == wanted
        && (query.is_empty() == reparsed.query().is_none())
        && reparsed.fragment().is_none()
        && reparsed.origin() == base.origin();
    same.then_some(reparsed)
}

/// The percent-decoded path segments of `url`; none for the root path `/`.
pub(crate) fn decoded_segments(url: &Url) -> Vec<String> {
    if url.path() == "/" {
        return Vec::new();
    }
    url.path_segments()
        .into_iter()
        .flatten()
        .map(|segment| {
            percent_encoding::percent_decode_str(segment)
                .decode_utf8_lossy()
                .into_owned()
        })
        .collect()
}
