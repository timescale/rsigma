use std::path::PathBuf;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rsigma_runtime::RuleDocumentTargets;
use tokio::sync::mpsc;

/// Whether a change to any of `event_paths` should reload the rules.
///
/// A YAML path always does, as before. A `json` path does when it is one of
/// the watched rule files or lies under a rule directory, so a document edit
/// reloads while an unrelated `json` file elsewhere does not. The extensions
/// match the way rules load: `yml` and `yaml` exactly, `json` in any case.
fn reload_relevant(event_paths: &[PathBuf], targets: &RuleDocumentTargets) -> bool {
    event_paths.iter().any(|path| {
        let extension = path.extension().and_then(|extension| extension.to_str());
        if matches!(extension, Some("yml" | "yaml")) {
            return true;
        }
        if !extension.is_some_and(|extension| extension.eq_ignore_ascii_case("json")) {
            return false;
        }
        let file_name = path.file_name();
        if file_name.is_some_and(|name| targets.files.iter().any(|file| file == name)) {
            return true;
        }
        targets.dirs.iter().any(|dir| path.starts_with(dir))
    })
}

/// Watches a path for file changes and sends reload signals via a channel.
///
/// In addition to the rules path, optionally watches pipeline file paths.
/// YAML changes and changes to rule documents in the watched rule directories
/// or files trigger a reload signal.
pub fn spawn_file_watcher(
    paths: &[(PathBuf, bool)],
    targets: RuleDocumentTargets,
    reload_tx: mpsc::Sender<()>,
) -> Option<RecommendedWatcher> {
    let tx = reload_tx.clone();
    let mut watcher = match RecommendedWatcher::new(
        move |res: Result<Event, notify::Error>| match res {
            Ok(event) => {
                if matches!(
                    event.kind,
                    EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                ) && reload_relevant(&event.paths, &targets)
                {
                    match tx.try_send(()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::debug!(
                                "Reload channel full, event coalesced into pending reload"
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::warn!("Reload channel closed, watcher event dropped");
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "File watcher error");
            }
        },
        // Following a link to `/` would add a watch per directory on the
        // filesystem, and such links are only loaded with this flag anyway.
        notify::Config::default().with_follow_symlinks(crate::follow_external_links()),
    ) {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "Could not create file watcher, hot-reload disabled");
            return None;
        }
    };

    for (path, recursive) in paths {
        let mode = if *recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        if let Err(e) = watcher.watch(path, mode) {
            tracing::warn!(
                error = %e,
                path = %path.display(),
                "Could not watch path for changes"
            );
        } else {
            tracing::info!(path = %path.display(), "Watching path for changes");
        }
    }

    Some(watcher)
}

/// Set up a SIGHUP handler that signals the central reload task and
/// kicks off source re-resolution.
///
/// SIGHUP just routes the signal into the same `reload_tx` channel the
/// file watcher and `POST /api/v1/reload` use, so every reload trigger
/// funnels through the one debounced reload task in `server::run_daemon`.
/// That task is what actually re-reads rules, enrichers, and (when
/// `daemon-tls` is built in) the TLS certificate and key. The Windows
/// build has no SIGHUP equivalent; operators rotate certs via
/// `POST /api/v1/reload` instead.
#[cfg(unix)]
pub async fn sighup_listener(
    reload_tx: mpsc::Sender<()>,
    source_requests: Option<rsigma_runtime::RefreshRequests>,
) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sig = match signal(SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "Could not register SIGHUP handler");
            return;
        }
    };

    loop {
        sig.recv().await;
        tracing::info!("SIGHUP received, triggering reload and source re-resolution");
        let _ = reload_tx.try_send(());
        if let Some(requests) = &source_requests {
            requests.request_all();
        }
    }
}

#[cfg(not(unix))]
pub async fn sighup_listener(
    _reload_tx: mpsc::Sender<()>,
    _source_requests: Option<rsigma_runtime::RefreshRequests>,
) {
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(dirs: &[&str], files: &[&str]) -> RuleDocumentTargets {
        RuleDocumentTargets {
            dirs: dirs.iter().map(PathBuf::from).collect(),
            files: files.iter().map(std::ffi::OsString::from).collect(),
        }
    }

    #[test]
    fn reload_relevant_signals_yaml_changes() {
        assert!(reload_relevant(
            &[PathBuf::from("/tmp/x/rules.yml")],
            &targets(&[], &[])
        ));
        assert!(reload_relevant(
            &[PathBuf::from("/tmp/x/rules.yaml")],
            &targets(&[], &[])
        ));
    }

    #[test]
    fn reload_relevant_signals_a_watched_document_file() {
        assert!(reload_relevant(
            &[PathBuf::from("/private/var/x/rules.json")],
            &targets(&[], &["rules.json"])
        ));
    }

    #[test]
    fn reload_relevant_signals_json_in_a_rule_directory() {
        assert!(reload_relevant(
            &[PathBuf::from("/tmp/rules/a.json")],
            &targets(&["/tmp/rules"], &[])
        ));
    }

    #[test]
    fn reload_relevant_matches_extensions_like_rule_loading() {
        assert!(reload_relevant(
            &[PathBuf::from("/tmp/rules/A.JSON")],
            &targets(&["/tmp/rules"], &[])
        ));
        assert!(!reload_relevant(
            &[PathBuf::from("/tmp/rules/a.YML")],
            &targets(&[], &[])
        ));
    }

    #[test]
    fn reload_relevant_ignores_json_elsewhere() {
        assert!(!reload_relevant(
            &[PathBuf::from("/tmp/sources/feed.json")],
            &targets(&["/tmp/rules"], &["rules.json"])
        ));
    }

    #[test]
    fn reload_relevant_ignores_json_without_targets() {
        assert!(!reload_relevant(
            &[PathBuf::from("/tmp/x/rules.json")],
            &targets(&[], &[])
        ));
    }
}
