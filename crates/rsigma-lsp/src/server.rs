//! LSP server implementation for Sigma detection rules.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, RwLock};
use tower_lsp_server::jsonrpc::Result;
use tower_lsp_server::ls_types::*;
use tower_lsp_server::{Client, LanguageServer};

use rsigma_parser::lint::LintConfig;

use crate::code_action;
use crate::completion;
use crate::data;
use crate::diagnostics;
use crate::formatting;

/// Debounce delay for diagnostics on text changes (milliseconds).
const DIAGNOSTICS_DEBOUNCE_MS: u64 = 150;

/// In-memory document state: latest text and version for each open file.
#[derive(Debug, Clone)]
struct DocumentState {
    text: String,
    version: i32,
}

/// The Sigma Language Server.
pub struct SigmaLanguageServer {
    client: Client,
    documents: Arc<RwLock<HashMap<Uri, DocumentState>>>,
    /// Abort handles for pending debounced diagnostic tasks.
    pending_diagnostics: Arc<Mutex<HashMap<Uri, tokio::task::AbortHandle>>>,
    /// Canonical paths of the workspace folders the client opened. A lint
    /// config is read only from inside one of them.
    workspace_roots: Arc<std::sync::RwLock<Vec<PathBuf>>>,
}

impl SigmaLanguageServer {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            documents: Arc::new(RwLock::new(HashMap::new())),
            pending_diagnostics: Arc::new(Mutex::new(HashMap::new())),
            workspace_roots: Arc::new(std::sync::RwLock::new(Vec::new())),
        }
    }

    /// Load lint config for a document by walking ancestors from the file URI.
    /// Only a config inside an open workspace folder is used; that folder is
    /// returned with it, as the root its pipeline files must stay inside.
    fn load_lint_config(&self, uri: &Uri) -> (LintConfig, Option<PathBuf>) {
        let roots = self
            .workspace_roots
            .read()
            .map(|roots| roots.clone())
            .unwrap_or_default();
        if let Some(path) = uri.to_file_path()
            && let Some(config_path) = LintConfig::find_in_ancestors(&path)
            && let Some(root) = containing_root(&config_path, &roots)
            && let Ok(config) = LintConfig::load(&config_path)
        {
            return (config, Some(root.clone()));
        }
        (LintConfig::default(), None)
    }

    /// Run diagnostics immediately on a blocking thread and publish results.
    async fn publish_diagnostics_now(&self, uri: &Uri, text: &str, version: i32) {
        let text = text.to_string();
        let (config, root) = self.load_lint_config(uri);
        let path = uri.to_file_path().map(|path| path.into_owned());
        let diags = match tokio::task::spawn_blocking(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                diagnostics::diagnose_with_config(&text, &config, root.as_deref(), path.as_deref())
            }))
        })
        .await
        {
            Ok(Ok(d)) => d,
            Ok(Err(_)) => {
                log::error!("panic in diagnostics::diagnose");
                vec![]
            }
            Err(e) => {
                log::error!("diagnostics task error: {e}");
                vec![]
            }
        };
        self.client
            .publish_diagnostics(uri.clone(), diags, Some(version))
            .await;
    }

    /// Schedule diagnostics with debounce. Cancels any pending run for this URI.
    async fn schedule_diagnostics(&self, uri: Uri, text: String, version: i32) {
        let client = self.client.clone();
        let pending = self.pending_diagnostics.clone();
        let uri_for_task = uri.clone();
        let (config, root) = self.load_lint_config(&uri);
        let path = uri.to_file_path().map(|path| path.into_owned());

        // Abort any existing pending task, then spawn the new one while holding
        // the lock so no concurrent call can slip in between.
        let mut guard: tokio::sync::MutexGuard<'_, _> = self.pending_diagnostics.lock().await;
        if let Some(handle) = guard.remove(&uri) {
            handle.abort();
        }

        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(DIAGNOSTICS_DEBOUNCE_MS)).await;

            let diags = match tokio::task::spawn_blocking(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    diagnostics::diagnose_with_config(
                        &text,
                        &config,
                        root.as_deref(),
                        path.as_deref(),
                    )
                }))
            })
            .await
            {
                Ok(Ok(d)) => d,
                Ok(Err(_)) => {
                    log::error!("panic in diagnostics::diagnose");
                    vec![]
                }
                Err(_) => return, // task was cancelled
            };

            client
                .publish_diagnostics(uri_for_task.clone(), diags, Some(version))
                .await;

            let _: Option<_> = pending.lock().await.remove(&uri_for_task);
        });

        guard.insert(uri, task.abort_handle());
    }

    /// Whether a URI and its text are a Sigma YAML rule or an IR document.
    fn is_rule_document(uri: &Uri, text: &str) -> bool {
        let path = uri.path().as_str();
        if path.ends_with(".yml") || path.ends_with(".yaml") {
            return true;
        }
        is_ir_document(uri, text)
    }
}

/// Whether the open document is an IR document.
///
/// This runs on every change of every open JSON file, so text that cannot
/// name the IR format or schema version, not even through a `\u` escape, is
/// rejected without decoding it.
fn is_ir_document(uri: &Uri, text: &str) -> bool {
    (text.contains(rsigma_ir::document::IR_DOCUMENT_FORMAT)
        || text.contains("ir_schema_version")
        || text.contains("\\u"))
        && uri
            .to_file_path()
            .is_some_and(|path| rsigma_ir::document::looks_like_ir_document(Some(&path), text))
}

/// The one of `roots` (canonical paths) that `path` resolves inside.
fn containing_root<'a>(path: &std::path::Path, roots: &'a [PathBuf]) -> Option<&'a PathBuf> {
    let real = std::fs::canonicalize(path).ok()?;
    roots.iter().find(|root| real.starts_with(root))
}

impl LanguageServer for SigmaLanguageServer {
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        #[allow(deprecated)]
        let folders: Vec<Uri> = match (params.workspace_folders, params.root_uri) {
            (Some(folders), _) => folders.into_iter().map(|folder| folder.uri).collect(),
            (None, Some(root)) => vec![root],
            (None, None) => Vec::new(),
        };
        let roots: Vec<PathBuf> = folders
            .iter()
            .filter_map(|uri| uri.to_file_path())
            .filter_map(|path| std::fs::canonicalize(path).ok())
            .collect();
        if let Ok(mut current) = self.workspace_roots.write() {
            *current = roots;
        }
        Ok(InitializeResult {
            capabilities: ServerCapabilities {
                // Full text sync — we get the entire document on every change.
                text_document_sync: Some(TextDocumentSyncCapability::Kind(
                    TextDocumentSyncKind::FULL,
                )),
                // Completions
                completion_provider: Some(CompletionOptions {
                    trigger_characters: Some(vec!["|".into(), ":".into(), " ".into(), "\n".into()]),
                    resolve_provider: Some(false),
                    ..Default::default()
                }),
                // Code actions (quick-fixes from lint)
                code_action_provider: Some(CodeActionProviderCapability::Simple(true)),
                // Hover
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                // Document symbols
                document_symbol_provider: Some(OneOf::Left(true)),
                // Formatting
                document_formatting_provider: Some(OneOf::Left(true)),
                document_range_formatting_provider: Some(OneOf::Left(true)),
                ..Default::default()
            },
            server_info: Some(ServerInfo {
                name: "rsigma-lsp".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
            offset_encoding: None,
        })
    }

    async fn initialized(&self, _params: InitializedParams) {
        log::info!("rsigma-lsp initialized");
    }

    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }

    // ── Document synchronization ────────────────────────────────────────

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = params.text_document.uri;
        let text = params.text_document.text;
        let version = params.text_document.version;

        if Self::is_rule_document(&uri, &text) {
            self.publish_diagnostics_now(&uri, &text, version).await;
        }

        let mut docs: tokio::sync::RwLockWriteGuard<'_, _> = self.documents.write().await;
        docs.insert(uri, DocumentState { text, version });
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        let uri = params.text_document.uri;
        let version = params.text_document.version;

        // FULL sync: the last content change has the full text.
        if let Some(change) = params.content_changes.into_iter().last() {
            let text = change.text;

            if Self::is_rule_document(&uri, &text) {
                self.schedule_diagnostics(uri.clone(), text.clone(), version)
                    .await;
            }

            let mut docs: tokio::sync::RwLockWriteGuard<'_, _> = self.documents.write().await;
            docs.insert(uri, DocumentState { text, version });
        }
    }

    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        let uri = params.text_document.uri;

        // Re-lint on save (belt and suspenders — didChange already does it).
        {
            let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
            if let Some(doc) = docs.get(&uri)
                && Self::is_rule_document(&uri, &doc.text)
            {
                self.publish_diagnostics_now(&uri, &doc.text, doc.version)
                    .await;
            }
        }
    }

    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        let uri = params.text_document.uri;

        // Cancel any pending diagnostics for this file.
        {
            let mut pending: tokio::sync::MutexGuard<'_, _> = self.pending_diagnostics.lock().await;
            if let Some(handle) = pending.remove(&uri) {
                handle.abort();
            }
        }

        let mut docs: tokio::sync::RwLockWriteGuard<'_, _> = self.documents.write().await;
        docs.remove(&uri);
        drop(docs);

        // Clear diagnostics for the closed file.
        self.client.publish_diagnostics(uri, vec![], None).await;
    }

    // ── Code actions (quick-fixes) ────────────────────────────────────

    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        let uri = &params.text_document.uri;

        let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
        let Some(doc) = docs.get(uri) else {
            return Ok(None);
        };
        if !Self::is_rule_document(uri, &doc.text) {
            return Ok(None);
        }

        let text = doc.text.clone();
        let (config, _) = self.load_lint_config(uri);
        let range = params.range;
        let uri_owned = uri.clone();

        let actions = match tokio::task::spawn_blocking(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                code_action::code_actions(&uri_owned, &text, &range, &config)
            }))
        })
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(_)) => {
                log::error!("panic in code_action::code_actions");
                vec![]
            }
            Err(e) => {
                log::error!("code action task error: {e}");
                vec![]
            }
        };

        if actions.is_empty() {
            Ok(None)
        } else {
            Ok(Some(
                actions
                    .into_iter()
                    .map(CodeActionOrCommand::CodeAction)
                    .collect(),
            ))
        }
    }

    // ── Formatting ──────────────────────────────────────────────────────

    async fn formatting(&self, params: DocumentFormattingParams) -> Result<Option<Vec<TextEdit>>> {
        let uri = &params.text_document.uri;

        let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
        let Some(doc) = docs.get(uri) else {
            return Ok(None);
        };
        if !Self::is_rule_document(uri, &doc.text) {
            return Ok(None);
        }
        let text = doc.text.clone();
        drop(docs);
        let path = uri.to_file_path().map(|path| path.into_owned());

        let outcome = match tokio::task::spawn_blocking(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                formatting::document_edits(path.as_deref(), &text)
            }))
        })
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => {
                log::error!("panic in formatting::document_edits");
                return Ok(None);
            }
            Err(error) => {
                log::error!("formatting task error: {error}");
                return Ok(None);
            }
        };

        match outcome {
            formatting::Outcome::Edits(edits) => Ok(Some(edits)),
            formatting::Outcome::Declined {
                message,
                level,
                show,
            } => {
                self.client.log_message(level, &message).await;
                if show {
                    self.client
                        .show_message(MessageType::WARNING, &message)
                        .await;
                }
                Ok(None)
            }
        }
    }

    async fn range_formatting(
        &self,
        params: DocumentRangeFormattingParams,
    ) -> Result<Option<Vec<TextEdit>>> {
        let uri = &params.text_document.uri;

        let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
        let Some(doc) = docs.get(uri) else {
            return Ok(None);
        };
        if !Self::is_rule_document(uri, &doc.text) {
            return Ok(None);
        }
        let text = doc.text.clone();
        drop(docs);
        let range = params.range;
        let path = uri.to_file_path().map(|path| path.into_owned());

        let outcome = match tokio::task::spawn_blocking(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                formatting::range_edits(path.as_deref(), &text, range)
            }))
        })
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => {
                log::error!("panic in formatting::range_edits");
                return Ok(None);
            }
            Err(error) => {
                log::error!("range formatting task error: {error}");
                return Ok(None);
            }
        };

        match outcome {
            formatting::Outcome::Edits(edits) => Ok(Some(edits)),
            formatting::Outcome::Declined {
                message,
                level,
                show,
            } => {
                self.client.log_message(level, &message).await;
                if show {
                    self.client
                        .show_message(MessageType::WARNING, &message)
                        .await;
                }
                Ok(None)
            }
        }
    }

    // ── Completions ─────────────────────────────────────────────────────

    async fn completion(&self, params: CompletionParams) -> Result<Option<CompletionResponse>> {
        let uri = &params.text_document_position.text_document.uri;
        let position = params.text_document_position.position;

        let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
        let Some(doc) = docs.get(uri) else {
            return Ok(None);
        };

        let text = doc.text.clone();
        if is_ir_document(uri, &text) {
            return Ok(None);
        }
        let items = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            completion::complete(&text, position)
        })) {
            Ok(items) => items,
            Err(_) => {
                log::error!("panic in completion::complete");
                vec![]
            }
        };
        if items.is_empty() {
            Ok(None)
        } else {
            Ok(Some(CompletionResponse::Array(items)))
        }
    }

    // ── Hover ───────────────────────────────────────────────────────────

    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let uri = &params.text_document_position_params.text_document.uri;
        let position = params.text_document_position_params.position;

        let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
        let Some(doc) = docs.get(uri) else {
            return Ok(None);
        };

        let text = doc.text.clone();
        if is_ir_document(uri, &text) {
            return Ok(None);
        }
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hover_at(&text, position)
        })) {
            Ok(r) => r,
            Err(_) => {
                log::error!("panic in hover_at");
                None
            }
        };
        Ok(result)
    }

    // ── Document symbols ────────────────────────────────────────────────

    async fn document_symbol(
        &self,
        params: DocumentSymbolParams,
    ) -> Result<Option<DocumentSymbolResponse>> {
        let uri = &params.text_document.uri;

        let docs: tokio::sync::RwLockReadGuard<'_, _> = self.documents.read().await;
        let Some(doc) = docs.get(uri) else {
            return Ok(None);
        };

        let text = doc.text.clone();
        let symbols = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            document_symbols(&text)
        })) {
            Ok(s) => s,
            Err(_) => {
                log::error!("panic in document_symbols");
                vec![]
            }
        };
        if symbols.is_empty() {
            Ok(None)
        } else {
            Ok(Some(DocumentSymbolResponse::Nested(symbols)))
        }
    }
}

// =============================================================================
// Hover — MITRE ATT&CK tags, modifier help
// =============================================================================

fn hover_at(text: &str, position: Position) -> Option<Hover> {
    let line = text.lines().nth(position.line as usize)?;
    let word = word_at(line, position.character as usize)?;

    // MITRE ATT&CK tag hover
    if let Some(info) = mitre_hover(word) {
        return Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value: info,
            }),
            range: None,
        });
    }

    // Modifier hover
    if let Some(info) = modifier_hover(word) {
        return Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value: info,
            }),
            range: None,
        });
    }

    None
}

/// Extract the word at a given column position (UTF-8 safe).
fn word_at(line: &str, col: usize) -> Option<&str> {
    // LSP columns are UTF-16 offsets; approximate as byte offset but clamp
    // to the nearest char boundary to avoid panics.
    let col = col.min(line.len());

    // Snap to nearest char boundary
    let col = if line.is_char_boundary(col) {
        col
    } else {
        // Walk backward to find a valid boundary
        (0..col)
            .rev()
            .find(|&i| line.is_char_boundary(i))
            .unwrap_or(0)
    };

    let is_word_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-';

    let bytes = line.as_bytes();

    let mut start = col;
    while start > 0 && start <= bytes.len() && is_word_byte(bytes[start - 1]) {
        start -= 1;
    }

    let mut end = col;
    while end < bytes.len() && is_word_byte(bytes[end]) {
        end += 1;
    }

    if start == end {
        return None;
    }

    // Final boundary check
    if line.is_char_boundary(start) && line.is_char_boundary(end) {
        Some(&line[start..end])
    } else {
        None
    }
}

fn mitre_hover(word: &str) -> Option<String> {
    // Match patterns like attack.t1059, attack.t1059.001, etc.
    let lower = word.to_lowercase();
    if lower.starts_with("attack.t") {
        let technique = &lower["attack.".len()..];
        return Some(format!(
            "**MITRE ATT&CK Technique**\n\n\
             `{}`\n\n\
             [View on MITRE ATT&CK](https://attack.mitre.org/techniques/{})",
            technique.to_uppercase(),
            technique.to_uppercase().replace('.', "/")
        ));
    }

    // Tactic hover from shared data
    data::MITRE_TACTICS
        .iter()
        .find(|(tag, _)| lower == *tag)
        .map(|(_, description)| format!("**MITRE ATT&CK Tactic**\n\n{description}"))
}

fn modifier_hover(word: &str) -> Option<String> {
    data::MODIFIERS
        .iter()
        .find(|(name, _)| *name == word)
        .map(|(name, desc)| format!("**`{name}`** \u{2014} {desc}"))
}

// =============================================================================
// Document symbols (hierarchical DocumentSymbol tree)
// =============================================================================

/// Build a hierarchical document symbol tree from the Sigma YAML text.
#[allow(deprecated)] // DocumentSymbol::deprecated field is itself deprecated
fn document_symbols(text: &str) -> Vec<DocumentSymbol> {
    let lines: Vec<&str> = text.lines().collect();
    let mut symbols = Vec::new();
    let sections = find_top_level_sections(&lines);

    for (key, value, start, end) in &sections {
        match key.as_str() {
            "title" => {
                let title = value.trim();
                if !title.is_empty() {
                    let sel = symbol_line_range(*start, lines[*start]);
                    symbols.push(DocumentSymbol {
                        name: title.to_string(),
                        detail: Some("title".to_string()),
                        kind: SymbolKind::STRING,
                        tags: None,
                        deprecated: None,
                        range: sel,
                        selection_range: sel,
                        children: None,
                    });
                }
            }
            "logsource" | "correlation" => {
                let sel = symbol_line_range(*start, lines[*start]);
                let full = symbol_section_range(*start, *end, &lines);
                symbols.push(DocumentSymbol {
                    name: key.clone(),
                    detail: None,
                    kind: SymbolKind::NAMESPACE,
                    tags: None,
                    deprecated: None,
                    range: full,
                    selection_range: sel,
                    children: None,
                });
            }
            "detection" => {
                let sel = symbol_line_range(*start, lines[*start]);
                let full = symbol_section_range(*start, *end, &lines);
                let children = detection_children(&lines, *start, *end);
                symbols.push(DocumentSymbol {
                    name: "detection".to_string(),
                    detail: None,
                    kind: SymbolKind::NAMESPACE,
                    tags: None,
                    deprecated: None,
                    range: full,
                    selection_range: sel,
                    children: if children.is_empty() {
                        None
                    } else {
                        Some(children)
                    },
                });
            }
            _ => {}
        }
    }

    symbols
}

/// Find top-level YAML sections: `(key, value_after_colon, start_line, end_line)`.
fn find_top_level_sections(lines: &[&str]) -> Vec<(String, String, usize, usize)> {
    let mut sections = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" {
            i += 1;
            continue;
        }

        let indent = line.len() - trimmed.len();
        if indent == 0
            && let Some(colon_pos) = trimmed.find(':')
        {
            let key = trimmed[..colon_pos].to_string();
            let value = trimmed[colon_pos + 1..].to_string();
            let start_line = i;

            // Find end of section: next top-level key or EOF
            let mut end_line = i;
            let mut j = i + 1;
            while j < lines.len() {
                let jline = lines[j];
                let jtrimmed = jline.trim();
                if jtrimmed.is_empty() || jtrimmed.starts_with('#') {
                    j += 1;
                    continue;
                }
                let jindent = jline.len() - jtrimmed.len();
                if jindent == 0 && jtrimmed.contains(':') {
                    break;
                }
                end_line = j;
                j += 1;
            }

            sections.push((key, value, start_line, end_line));
            i = j;
            continue;
        }

        i += 1;
    }

    sections
}

/// Build child symbols for the detection block, dynamically detecting indent.
#[allow(deprecated)]
fn detection_children(
    lines: &[&str],
    section_start: usize,
    section_end: usize,
) -> Vec<DocumentSymbol> {
    let mut children = Vec::new();
    let mut detection_indent: Option<usize> = None;

    let mut i = section_start + 1;
    while i <= section_end {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }

        let indent = line.len() - trimmed.len();

        // First indented line with a colon sets the detection indent level
        if detection_indent.is_none() && indent > 0 && trimmed.contains(':') {
            detection_indent = Some(indent);
        }

        if let Some(det_indent) = detection_indent
            && indent == det_indent
            && let Some(colon_pos) = trimmed.find(':')
        {
            let key = trimmed[..colon_pos].trim();
            if key.is_empty() {
                i += 1;
                continue;
            }

            // Find the end of this child section
            let child_start = i;
            let mut child_end = i;
            let mut j = i + 1;
            while j <= section_end {
                let jline = lines[j];
                let jtrimmed = jline.trim();
                if jtrimmed.is_empty() || jtrimmed.starts_with('#') {
                    j += 1;
                    continue;
                }
                let jindent = jline.len() - jtrimmed.len();
                if jindent <= det_indent {
                    break;
                }
                child_end = j;
                j += 1;
            }

            let kind = if key == "condition" {
                SymbolKind::BOOLEAN
            } else {
                SymbolKind::FIELD
            };

            let sel = symbol_line_range(child_start, lines[child_start]);
            let full = symbol_section_range(child_start, child_end, lines);

            children.push(DocumentSymbol {
                name: key.to_string(),
                detail: None,
                kind,
                tags: None,
                deprecated: None,
                range: full,
                selection_range: sel,
                children: None,
            });

            i = j;
            continue;
        }

        i += 1;
    }

    children
}

/// Range covering a single line.
fn symbol_line_range(line_idx: usize, line: &str) -> Range {
    let start = Position::new(line_idx as u32, 0);
    let end_col = line.len().min(u32::MAX as usize) as u32;
    Range::new(start, Position::new(line_idx as u32, end_col))
}

/// Range covering from `start_line` to `end_line` (inclusive).
fn symbol_section_range(start_line: usize, end_line: usize, lines: &[&str]) -> Range {
    let start = Position::new(start_line as u32, 0);
    let end_col = lines[end_line].len().min(u32::MAX as usize) as u32;
    Range::new(start, Position::new(end_line as u32, end_col))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lint_config_is_used_only_inside_a_workspace_folder() {
        let dir = std::env::temp_dir().join(format!("rsigma-lsp-roots-{}", std::process::id()));
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let inside = workspace.join(".rsigma-lint.yml");
        let outside = dir.join(".rsigma-lint.yml");
        std::fs::write(&inside, "").unwrap();
        std::fs::write(&outside, "").unwrap();
        let roots = vec![std::fs::canonicalize(&workspace).unwrap()];
        assert_eq!(containing_root(&inside, &roots), Some(&roots[0]));
        assert_eq!(containing_root(&outside, &roots), None);
        assert_eq!(containing_root(&inside, &[]), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod ir_document_tests {
    use super::*;

    fn uri(path: &str) -> Uri {
        path.parse().unwrap()
    }

    #[test]
    fn is_rule_document_cases() {
        let document = r#"{"format":"rsigma-ir","ir_schema_version":4,"rules":[]}"#;
        assert!(SigmaLanguageServer::is_rule_document(
            &uri("file:///tmp/rules.yml"),
            "title: T\n"
        ));
        assert!(SigmaLanguageServer::is_rule_document(
            &uri("file:///tmp/rules.json"),
            document
        ));
        assert!(!SigmaLanguageServer::is_rule_document(
            &uri("file:///tmp/package.json"),
            r#"{"name":"not a rule"}"#
        ));
        assert!(SigmaLanguageServer::is_rule_document(
            &uri("file:///tmp/rules.yaml"),
            document
        ));
    }

    #[test]
    fn is_ir_document_matches_the_content_sniff() {
        let json = uri("file:///tmp/rules.json");
        for (text, expected) in [
            (r#"{"format":"rsigma-ir","rules":[]}"#, true),
            (r#"{"ir_schema_version":4,"rules":[]}"#, true),
            (r#"{"format":"rsigma\u002dir","rules":[]}"#, true),
            (r#"{"ir_schema\u005fversion":4,"rules":[]}"#, true),
            (r#"{"format":"other","rules":[]}"#, false),
            (r#"{"name":"caf\u00e9"}"#, false),
        ] {
            let path = json.to_file_path().unwrap();
            assert_eq!(
                rsigma_ir::document::looks_like_ir_document(Some(&path), text),
                expected,
                "{text}"
            );
            assert_eq!(is_ir_document(&json, text), expected, "{text}");
        }
    }
}
