//! Checks on files a project checkout supplies: version-control metadata,
//! `gitdir:` pointers, the manifests and lockfiles that mark an earlier
//! build's output, and the content of the result, findings, and report files
//! earlier runs wrote.
//!
//! Std and `serde_json` only, so the fuzz workspace includes this file by
//! path.

use std::ffi::OsStr;
use std::path::PathBuf;

/// Names of the directories and files that hold version-control metadata
/// (Git, Mercurial, Subversion, Jujutsu, Sapling, Bazaar, Darcs, Pijul,
/// Fossil, and CVS). Fossil keeps its checkout state in the files
/// `.fslckout` and `_FOSSIL_`.
pub(crate) const VCS_NAMES: [&str; 11] = [
    ".git",
    ".hg",
    ".svn",
    ".jj",
    ".sl",
    ".bzr",
    "_darcs",
    ".pijul",
    ".fslckout",
    "_FOSSIL_",
    "CVS",
];

/// Whether a path component, a directory or a file, names version-control
/// metadata.
///
/// The comparison ignores ASCII case, as case-insensitive filesystems do.
/// Windows also opens `.git.`, `.git ` and `.git::$INDEX_ALLOCATION` as the
/// `.git` directory, so trailing dots and spaces and anything after a `:`
/// are ignored too.
pub(crate) fn is_vcs_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    let name = name.split(':').next().unwrap_or_default();
    let name = name.trim_end_matches(['.', ' ']);
    VCS_NAMES.iter().any(|vcs| name.eq_ignore_ascii_case(vcs))
}

/// The directory a `.git` file names on its first line (`gitdir: <path>`),
/// as written. Worktrees and submodules keep their repository there.
pub(crate) fn parse_gitdir_pointer(contents: &[u8]) -> Option<PathBuf> {
    let line = contents.split(|byte| *byte == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let target = line.strip_prefix("gitdir:")?.trim();
    (!target.is_empty()).then(|| PathBuf::from(target))
}

/// Whether `contents` is a manifest `backend build` wrote: a JSON object with
/// a numeric `manifest_version`, a string `group` and `output`, and a `rules`
/// list. The file next to one is an earlier build's query output, whichever
/// group or path produced it.
pub(crate) fn is_manifest(contents: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(contents) else {
        return false;
    };
    value
        .get("manifest_version")
        .is_some_and(serde_json::Value::is_u64)
        && value.get("group").is_some_and(serde_json::Value::is_string)
        && value
            .get("output")
            .is_some_and(serde_json::Value::is_string)
        && value.get("rules").is_some_and(serde_json::Value::is_array)
}

/// Whether `contents` is a lockfile `ruleset build` wrote: a JSON object with
/// a numeric `lock_version`, a string `ruleset`, and a `documents` list. The
/// directory holding one is an earlier build's output, under whichever
/// ruleset name built it.
pub(crate) fn is_lockfile(contents: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(contents) else {
        return false;
    };
    value
        .get("lock_version")
        .is_some_and(serde_json::Value::is_u64)
        && value
            .get("ruleset")
            .is_some_and(serde_json::Value::is_string)
        && value
            .get("documents")
            .is_some_and(serde_json::Value::is_array)
}

/// How much of an existing output [`holds_rsigma_results`] reads. A file
/// whose first 64 MiB are rsigma results is one; the rest is not parsed.
const MAX_SCANNED_BYTES: u64 = 64 * 1024 * 1024;

/// The header rows `engine eval` writes for its table, CSV, and TSV output.
const RESULT_HEADERS: [&[&str]; 2] = [
    &["LEVEL", "RULE", "TYPE", "DETAIL"],
    &["RULESET", "LEVEL", "RULE", "TYPE", "DETAIL"],
];

/// Whether `value` is a result rsigma writes: a detection or correlation
/// (`rule_title` with `matched_fields` or `correlation_type`), or an OCSF
/// finding whose `metadata.product.name` is `rsigma`.
fn is_result(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    let native = value.get("rule_title").is_some_and(Value::is_string)
        && (value.get("matched_fields").is_some_and(Value::is_array)
            || value.get("correlation_type").is_some_and(Value::is_string));
    let ocsf = value.get("class_uid").is_some_and(Value::is_u64)
        && value
            .pointer("/metadata/product/name")
            .and_then(Value::as_str)
            == Some("rsigma");
    native || ocsf
}

/// Whether `tail`, the text after the last complete value of a result
/// stream, could be the start of an rsigma result: `{` and then the
/// `rule_title` key every native result begins with, or a prefix of that.
fn opens_a_result(tail: &[u8]) -> bool {
    let tail: Vec<u8> = tail
        .iter()
        .copied()
        .skip_while(u8::is_ascii_whitespace)
        .collect();
    let Some((b'{', rest)) = tail.split_first() else {
        return tail.is_empty();
    };
    let rest: &[u8] = {
        let start = rest
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(rest.len());
        &rest[start..]
    };
    let key = b"\"rule_title\"";
    rest.starts_with(key) || key.starts_with(rest)
}

/// Keeps the bytes read since the last complete value, so the cut-off tail
/// of an interrupted stream can be inspected.
struct Recorder<R> {
    inner: R,
    seen: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
}

impl<R: std::io::Read> std::io::Read for Recorder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.seen.borrow_mut().extend_from_slice(&buf[..read]);
        Ok(read)
    }
}

/// Whether the text from `reader` is output `engine eval --output` or
/// `rule backtest --findings` writes, so replacing it destroys nothing but an
/// earlier run's results: an empty file; a table, CSV, or TSV that starts
/// with the header row `engine eval` prints; or a stream of JSON values (one
/// per line, or pretty-printed) that are each an rsigma result or OCSF
/// finding. A run that was interrupted may leave the last value cut short,
/// which is accepted when a complete result precedes it or its text so far
/// opens a result. Only the first [`MAX_SCANNED_BYTES`] are read.
pub(crate) fn holds_rsigma_results(reader: impl std::io::Read) -> bool {
    use std::io::BufRead;
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, reader.take(MAX_SCANNED_BYTES));
    let Ok(start) = reader.fill_buf() else {
        return false;
    };
    let first_line = start.split(|b| *b == b'\n').next().unwrap_or_default();
    if let Ok(line) = std::str::from_utf8(first_line) {
        let line = line.trim_end_matches(['\r', ' ']);
        if RESULT_HEADERS.iter().any(|headers| {
            line == headers.join(",")
                || line == headers.join("\t")
                || line.split_whitespace().eq(headers.iter().copied())
        }) {
            return true;
        }
    }

    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let recorder = Recorder {
        inner: reader,
        seen: seen.clone(),
    };
    let mut stream =
        serde_json::Deserializer::from_reader(recorder).into_iter::<serde_json::Value>();
    let mut complete = 0usize;
    let mut consumed = 0usize;
    loop {
        match stream.next() {
            None => return true,
            Some(Ok(value)) => {
                if !is_result(&value) {
                    return false;
                }
                complete += 1;
                let offset = stream.byte_offset();
                seen.borrow_mut().drain(..offset - consumed);
                consumed = offset;
            }
            Some(Err(error)) if error.is_eof() => {
                return complete > 0 || opens_a_result(&seen.borrow());
            }
            Some(Err(_)) => return false,
        }
    }
}

/// The opening of the Markdown report `rule scorecard --report` writes.
const SCORECARD_MARKDOWN: &str = "# Detection scorecard\n\n- Rules: ";

/// The opening of the HTML report `rule scorecard --report` writes, through
/// its title.
const SCORECARD_HTML: &str = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Detection scorecard</title>\n";

/// Whether `contents` is a report `rule scorecard --report` wrote, or the
/// start of one: the Markdown report's summary and sections, or the HTML
/// report's fixed opening.
pub(crate) fn holds_scorecard_report(contents: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(contents) else {
        return false;
    };
    if text.is_empty() {
        return true;
    }
    for opening in [SCORECARD_HTML, SCORECARD_MARKDOWN] {
        if opening.starts_with(text) {
            return true;
        }
    }
    if text.starts_with(SCORECARD_HTML) {
        return true;
    }
    if !text.starts_with(SCORECARD_MARKDOWN) {
        return false;
    }
    const LINE_STARTS: [&str; 7] = [
        "- Verdicts: ",
        "- Portfolio precision proxy: ",
        "- ATT&CK: ",
        "## Retire (",
        "## Tune (",
        "## Keep (",
        "|",
    ];
    let mut lines = text.split('\n').skip(3).peekable();
    while let Some(line) = lines.next() {
        let last = lines.peek().is_none();
        let ok = line.is_empty()
            || LINE_STARTS.iter().any(|start| line.starts_with(start))
            || (last && LINE_STARTS.iter().any(|start| start.starts_with(line)));
        if !ok {
            return false;
        }
    }
    text.split('\n')
        .nth(2)
        .and_then(|line| line.strip_prefix("- Rules: "))
        .is_some_and(|count| count.bytes().all(|b| b.is_ascii_digit()))
}

/// `sql` in a form two statements can be compared in: ASCII lowercase, runs
/// of whitespace collapsed to one space, and no space next to `(`, `)` or
/// `,`. SQLite stores a table's statement as written, and `ALTER TABLE ADD
/// COLUMN` splices `, <column>` in before the closing parenthesis.
pub(crate) fn normalize_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut pending_space = false;
    for ch in sql.chars() {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        let punctuation = matches!(ch, '(' | ')' | ',');
        if pending_space && !punctuation && !out.is_empty() && !out.ends_with(['(', ',']) {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch.to_ascii_lowercase());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcs_names_match_the_forms_a_filesystem_opens() {
        for name in [
            ".git",
            ".GIT",
            ".Hg",
            ".svn",
            ".git.",
            ".git ",
            ".git::$INDEX_ALLOCATION",
            ".jj",
            ".sl",
            ".BZR",
            "_darcs",
            ".pijul",
            ".fslckout",
            "_FOSSIL_",
            "CVS",
            "cvs.",
        ] {
            assert!(is_vcs_name(OsStr::new(name)), "{name}");
        }
        for name in [
            "git",
            ".github",
            ".gitignore",
            "x.git",
            ".",
            "..",
            ".jjx",
            "darcs",
            "_FOSSIL",
        ] {
            assert!(!is_vcs_name(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn gitdir_pointers_name_their_first_line_target() {
        assert_eq!(
            parse_gitdir_pointer(b"gitdir: ../.git/worktrees/x\n"),
            Some(PathBuf::from("../.git/worktrees/x"))
        );
        assert_eq!(
            parse_gitdir_pointer(b"gitdir:/abs/path"),
            Some(PathBuf::from("/abs/path"))
        );
        assert_eq!(parse_gitdir_pointer(b"gitdir:   \n"), None);
        assert_eq!(parse_gitdir_pointer(b"ref: refs/heads/main\n"), None);
        assert_eq!(parse_gitdir_pointer(b""), None);
    }

    #[test]
    fn manifests_and_lockfiles_are_recognized() {
        let manifest = br#"{"manifest_version":1,"group":"g","output":"build/q.sql","rules":[]}"#;
        assert!(is_manifest(manifest));
        assert!(!is_manifest(
            br#"{"group":"g","output":"build/q.sql","rules":[]}"#
        ));
        assert!(!is_manifest(
            br#"{"manifest_version":1,"group":"g","output":"q"}"#
        ));
        assert!(!is_manifest(b"not json"));

        let lock = br#"{"lock_version":1,"ruleset":"local","documents":[]}"#;
        assert!(is_lockfile(lock));
        assert!(!is_lockfile(br#"{"lock_version":1,"ruleset":"local"}"#));
        assert!(!is_lockfile(b"{}"));
    }

    const DETECTION: &str = r#"{"rule_title":"Whoami","rule_id":"x","level":"low","tags":[],"matched_selections":["selection"],"matched_fields":[]}"#;
    const CORRELATION: &str = r#"{"rule_title":"Brute force","correlation_type":"event_count","group_key":[],"aggregated_value":3.0,"timespan_secs":60}"#;
    const OCSF: &str = r#"{"class_uid":2004,"metadata":{"product":{"name":"rsigma","vendor_name":"rsigma"}},"message":"Whoami"}"#;

    #[test]
    fn result_streams_are_recognized_including_a_cut_off_tail() {
        let results = |text: &str| holds_rsigma_results(text.as_bytes());
        assert!(results(""));
        assert!(results("\n\n"));
        assert!(results(&format!("{DETECTION}\n{CORRELATION}\n{OCSF}\n")));
        let pretty = serde_json::to_string_pretty(
            &serde_json::from_str::<serde_json::Value>(DETECTION).unwrap(),
        )
        .unwrap();
        assert!(results(&format!("{pretty}\n{pretty}\n")));
        assert!(results(&format!("{DETECTION}\n{}", &CORRELATION[..30])));
        assert!(results(&DETECTION[..20]));
        assert!(results("{\"rule_ti"));
        assert!(results("{\n  \"rule_title\": \"x"));
        assert!(results("LEVEL,RULE,TYPE,DETAIL\nlow,Whoami,detection,x\n"));
        assert!(results("RULESET\tLEVEL\tRULE\tTYPE\tDETAIL\n"));
        assert!(results(
            "LEVEL  RULE    TYPE       DETAIL\n-----  ------  ---------  ------\n"
        ));

        assert!(!results("fn main() {}\n"));
        assert!(!results("{\"name\":\"pkg\",\"version\":\"1.0\"}\n"));
        assert!(!results(&format!("{DETECTION}\n{{\"name\":\"pkg\"}}\n")));
        assert!(!results(&format!("{DETECTION}\nnot json\n")));
        assert!(!results("{\"name\": \"pk"));
        assert!(!results("[1, 2, 3]"));
        assert!(!results("LEVEL,RULE\n"));
        assert!(!results(
            r#"{"class_uid":2004,"metadata":{"product":{"name":"other"}}}"#
        ));
    }

    #[test]
    fn scorecard_reports_are_recognized_including_a_cut_off_tail() {
        let markdown = "# Detection scorecard\n\n- Rules: 3\n- Verdicts: 1 keep, 1 tune, 1 retire\n- Portfolio precision proxy: 0.50\n\n## Retire (1)\n\n| Rule | Level | Precision | Volume | FP | ATT&CK | Reason |\n|---|---|---|---|---|---|---|\n| X | low | 0.10 | 4 | 1 | - | noisy |\n";
        assert!(holds_scorecard_report(markdown.as_bytes()));
        assert!(holds_scorecard_report(
            &markdown.as_bytes()[..markdown.len() - 9]
        ));
        assert!(holds_scorecard_report(b"# Detection sc"));
        assert!(holds_scorecard_report(b""));
        let html = format!("{SCORECARD_HTML}<style></style>\n</head>\n<body>\n</body>\n</html>\n");
        assert!(holds_scorecard_report(html.as_bytes()));
        assert!(holds_scorecard_report(&html.as_bytes()[..40]));

        assert!(!holds_scorecard_report(
            b"# Project README\n\nSome notes.\n"
        ));
        assert!(!holds_scorecard_report(
            b"# Detection scorecard\n\n- Rules: three\n"
        ));
        assert!(!holds_scorecard_report(
            format!("{markdown}\nUnrelated notes the user added.\n").as_bytes()
        ));
        assert!(!holds_scorecard_report(
            b"<!doctype html>\n<html><title>Mine</title>"
        ));
    }

    #[test]
    fn sql_normalizes_layout_and_case() {
        let created = "CREATE TABLE t (\n    id INTEGER PRIMARY KEY,\n    v TEXT NOT NULL\n)";
        let altered =
            "CREATE TABLE t (\n    id INTEGER PRIMARY KEY,\n    v TEXT NOT NULL\n, w TEXT)";
        assert_eq!(
            normalize_sql(created),
            "create table t(id integer primary key,v text not null)"
        );
        assert_eq!(
            normalize_sql(altered),
            "create table t(id integer primary key,v text not null,w text)"
        );
        assert_eq!(
            normalize_sql(&normalize_sql(altered)),
            normalize_sql(altered)
        );
    }
}
