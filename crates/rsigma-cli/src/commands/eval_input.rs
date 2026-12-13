//! Resolve every eval input before either results or field reports can be written.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::process;

use super::corpus::{CorpusFile, CorpusKind, walk_dir};
use super::evtx::EvtxArgs;
use crate::exit_code;
use crate::output::{output_path_is_inside, same_output_path};

#[derive(Clone, Debug)]
pub(crate) enum EventSource {
    SingleJson(String),
    Stdin,
    Files(Vec<CorpusFile>, EvtxArgs),
}

pub(crate) fn resolve_event_source(
    events: Vec<String>,
    evtx: EvtxArgs,
    output: Option<&Path>,
    report: Option<&Path>,
) -> EventSource {
    if let (Some(output), Some(report)) = (output, report)
        && same_output_path(output, report)
    {
        eprintln!(
            "error: --observe-fields-report '{}' is the same path as --output '{}'",
            report.display(),
            output.display()
        );
        process::exit(exit_code::CONFIG_ERROR);
    }
    let outputs = [
        output.map(|path| ("--output", path)),
        report.map(|path| ("--observe-fields-report", path)),
    ];

    if events.is_empty() {
        // Redirected stdin can itself be a file that --output would truncate.
        for (flag, path) in outputs.into_iter().flatten() {
            if path.is_file() && aliases_stdin(path) {
                eprintln!("error: {flag} '{}' is the stdin input file", path.display());
                process::exit(exit_code::CONFIG_ERROR);
            }
        }
        return EventSource::Stdin;
    }
    if events.iter().any(|event| !event.starts_with('@')) {
        if events.len() != 1 {
            eprintln!(
                "error: inline JSON must be the only --event; repeat --event only with @paths"
            );
            process::exit(exit_code::CONFIG_ERROR);
        }
        let json = events.into_iter().next().expect("one inline event");
        if let Err(e) = rsigma_eval::event::parse_json(&json) {
            eprintln!("Invalid JSON event: {e}");
            process::exit(exit_code::RULE_ERROR);
        }
        return EventSource::SingleJson(json);
    }

    // A missing output cannot alias an existing file. Still check all output
    // paths against directory roots, even when the directories are empty.
    let existing = outputs.map(|entry| entry.filter(|(_, path)| path.try_exists().unwrap_or(true)));
    let mut files = Vec::new();
    for event in &events {
        let root = Path::new(&event[1..]);
        let metadata = fs::metadata(root).unwrap_or_else(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                eprintln!("Event file not found: {}", root.display());
            } else {
                eprintln!("Error opening event file '{}': {e}", root.display());
            }
            process::exit(exit_code::RULE_ERROR);
        });
        let start = files.len();
        if metadata.is_dir() {
            for (flag, path) in outputs.into_iter().flatten() {
                if same_output_path(path, root) || output_path_is_inside(path, root) {
                    eprintln!(
                        "error: {flag} '{}' is inside the --event input directory '{}'",
                        path.display(),
                        root.display()
                    );
                    process::exit(exit_code::CONFIG_ERROR);
                }
            }
            walk_dir(root, &mut files).unwrap_or_else(|e| {
                eprintln!("error: {e}");
                process::exit(exit_code::RULE_ERROR);
            });
            files[start..].sort_by(|a, b| a.key.cmp(&b.key));
        } else {
            files.push(CorpusFile::single(root));
        }
        // Directory walks yield only regular files. An explicit root can
        // also be a pipe or device that must only be opened once.
        let live = !metadata.is_dir() && !metadata.is_file();
        for file in &files[start..] {
            for (flag, path) in existing.into_iter().flatten() {
                if same_output_path(path, &file.path) {
                    eprintln!(
                        "error: {flag} '{}' is the --event input file",
                        path.display()
                    );
                    process::exit(exit_code::CONFIG_ERROR);
                }
            }
            preflight_file(file, evtx, live);
        }
    }
    EventSource::Files(files, evtx)
}

#[cfg(unix)]
fn aliases_stdin(path: &Path) -> bool {
    // The redirected file may no longer grant read access by name.
    let Ok(input) = rustix::fs::fstat(io::stdin()) else {
        return false;
    };
    rustix::fs::stat(path).is_ok_and(|out| input.st_dev == out.st_dev && input.st_ino == out.st_ino)
}

#[cfg(not(unix))]
fn aliases_stdin(path: &Path) -> bool {
    use same_file::Handle;
    matches!((Handle::stdin(), Handle::from_path(path)), (Ok(a), Ok(b)) if a == b)
}

fn preflight_file(file: &CorpusFile, evtx: EvtxArgs, live: bool) {
    let path = &file.path;
    if file.kind == CorpusKind::Evtx {
        if live {
            eprintln!(
                "Error opening EVTX file '{}': expected a regular file",
                path.display()
            );
            process::exit(exit_code::RULE_ERROR);
        }
        #[cfg(feature = "evtx")]
        {
            if let Err(e) =
                rsigma_runtime::EvtxFileReader::open_with_shape(path, evtx.evtx_shape.into())
            {
                eprintln!("Error opening EVTX file '{}': {e}", path.display());
                process::exit(exit_code::RULE_ERROR);
            }
            return;
        }
        #[cfg(not(feature = "evtx"))]
        {
            let _ = evtx;
            eprintln!(
                "error: cannot read '{}' (built without the evtx feature)",
                path.display()
            );
            process::exit(exit_code::CONFIG_ERROR);
        }
    }
    if let Err(e) = check_readable(path, live) {
        eprintln!("Error opening event file '{}': {e}", path.display());
        process::exit(exit_code::RULE_ERROR);
    }
}

fn check_readable(path: &Path, live: bool) -> io::Result<()> {
    if !live {
        File::open(path)?;
    } else {
        // Even a nonblocking probe can connect a waiting FIFO writer and
        // discard its data when the probe closes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if path.metadata()?.file_type().is_socket() {
                return Err(io::Error::other("cannot read a socket as an event file"));
            }
            rustix::fs::access(path, rustix::fs::Access::READ_OK)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_sorts_each_directory_without_reordering_roots() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("events");
        fs::create_dir_all(root.join("a")).unwrap();
        fs::write(root.join("a/first.jsonl"), "{}").unwrap();
        fs::write(root.join("a.log"), "line").unwrap();
        let last = dir.path().join("z.ndjson");
        fs::write(&last, "{}").unwrap();
        let events = vec![
            format!("@{}", last.display()),
            format!("@{}", root.display()),
        ];
        let EventSource::Files(files, _) =
            resolve_event_source(events, EvtxArgs::default(), None, None)
        else {
            panic!("expected files");
        };
        let keys: Vec<_> = files.iter().map(|file| file.key.as_str()).collect();
        assert_eq!(keys, ["z.ndjson", "a.log", "a/first.jsonl"]);
    }
}
