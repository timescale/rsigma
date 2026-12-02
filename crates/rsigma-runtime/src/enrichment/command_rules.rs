//! Load-time rules for a `command` enricher's argv and environment.
//!
//! The argv is the operator's: no `${detection.*}` or `${correlation.*}`
//! value may appear in it, wherever it is and whatever the program. Event
//! values reach the command only through `env` values, which the program
//! reads as data, and only under literal keys that do not make a program
//! load code. `cmd` expands `%NAME%` before it parses its command line, so
//! a `cmd` argv cannot expand a variable that holds an event value that way.

use std::collections::HashMap;

use regex::Regex;

use super::template::{TemplateRef, template_refs};

/// Variables that make shells, interpreters, linkers, or tools load or run
/// code, compared without regard to case.
const LOADER_VARIABLES: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "IFS",
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SHELL",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "BROWSER",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "CLASSPATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "TCLLIBPATH",
    "ZDOTDIR",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "PSMODULEPATH",
];

/// Prefixes of variable families that load code (`LD_PRELOAD`,
/// `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, …).
const LOADER_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "PYTHON",
    "NODE_",
    "PERL",
    "RUBY",
    "LUA_",
    "PHP",
    "GIT_",
    "R_",
    "DENO_",
    "BUN_",
    "LESS",
];

fn loads_code(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    LOADER_VARIABLES.contains(&name.as_str())
        || LOADER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// The program's file name, lowercased, without a directory or a Windows
/// executable extension.
fn program_name(path: &str) -> String {
    let base = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    for ext in [".exe", ".com"] {
        if let Some(stem) = base.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    base
}

/// `text` with its `${ENV_VAR}` references expanded and every other
/// reference kept as written.
fn resolve_env(text: &str) -> String {
    let mut out = String::new();
    let mut pos = 0;
    for (range, reference) in template_refs(text) {
        out.push_str(&text[pos..range.start]);
        match reference {
            TemplateRef::Env(name) => out.push_str(&std::env::var(name).unwrap_or_default()),
            TemplateRef::Result(_) => out.push_str(&text[range.clone()]),
        }
        pos = range.end;
    }
    out.push_str(&text[pos..]);
    out
}

pub(crate) fn has_result_ref(text: &str) -> bool {
    template_refs(text).any(|(_, r)| matches!(r, TemplateRef::Result(_)))
}

/// Why `argv` and `env` could let an event value reach the command other
/// than as data, with the config field at fault, or `None` when they
/// cannot.
pub(crate) fn command_problem(
    argv: &[String],
    env: &HashMap<String, String>,
) -> Option<(&'static str, String)> {
    if let Some(i) = argv.iter().position(|arg| has_result_ref(arg)) {
        return Some((
            "command",
            format!("command[{i}] uses an event value; pass it through env instead"),
        ));
    }

    let mut env: Vec<(&String, &String)> = env.iter().collect();
    env.sort();
    if env.iter().any(|(key, _)| key.contains("${")) {
        return Some(("env", "env key must be literal".to_string()));
    }
    let from_event: Vec<&String> = env
        .iter()
        .filter(|(_, value)| has_result_ref(value))
        .map(|(key, _)| *key)
        .collect();
    if let Some(key) = from_event.iter().find(|key| loads_code(key)) {
        return Some((
            "env",
            format!("env {key} loads code; it cannot take an event value"),
        ));
    }

    if argv
        .first()
        .is_some_and(|program| program_name(&resolve_env(program)) == "cmd")
    {
        for key in from_event {
            // A key too long to compile counts as expanded everywhere.
            let expansion = Regex::new(&format!("(?i)%{}(:[^%]*)?%", regex::escape(key))).ok();
            let expanded = |arg: &String| {
                expansion
                    .as_ref()
                    .is_none_or(|re| re.is_match(&resolve_env(arg)))
            };
            if let Some(i) = argv.iter().position(expanded) {
                return Some((
                    "command",
                    format!(
                        "command[{i}] expands %{key}% before cmd parses it, and {key} takes an event value; use !{key}! with /V:ON instead"
                    ),
                ));
            }
        }
    }
    None
}
