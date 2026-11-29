//! The `--runtime-placeholders` policy for rules that fill `expand`
//! placeholders from event fields at match time.

use std::process;

use rsigma_eval::RuntimePlaceholderRule;
use rsigma_eval::error::format_placeholders;

use crate::exit_code;

/// Accepted `--runtime-placeholders` values.
pub(crate) const POLICIES: [&str; 3] = ["allow", "warn", "reject"];

/// What a command does with rules that have runtime placeholders.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RuntimePlaceholderPolicy {
    /// Load them without a word.
    Allow,
    /// Load them and print one warning per rule.
    #[default]
    Warn,
    /// Refuse them as compile errors.
    Reject,
}

impl RuntimePlaceholderPolicy {
    /// Parse a policy, exiting with a configuration error when it is not
    /// one of [`POLICIES`] (a value from a config file is not checked by
    /// the flag's parser).
    pub(crate) fn parse_or_exit(value: &str) -> Self {
        match value {
            "allow" => Self::Allow,
            "warn" => Self::Warn,
            "reject" => Self::Reject,
            other => {
                eprintln!(
                    "error: invalid runtime placeholder policy '{other}' (expected allow, warn, or reject)"
                );
                process::exit(exit_code::CONFIG_ERROR);
            }
        }
    }

    pub(crate) fn rejects(self) -> bool {
        self == Self::Reject
    }

    /// Apply the policy to the rules a load left with runtime placeholders:
    /// print the warnings under `warn` (unless `quiet`), and under `reject`
    /// exit with a rule error naming the first rule.
    pub(crate) fn report(self, rules: &[RuntimePlaceholderRule], quiet: bool) {
        match self {
            Self::Allow => {}
            Self::Warn => {
                if !quiet {
                    for rule in rules {
                        eprintln!("{}", warning_line(rule));
                    }
                }
            }
            Self::Reject => {
                if let Some(rule) = rules.first() {
                    eprintln!("Error compiling rules: {}", rule.to_error());
                    process::exit(exit_code::RULE_ERROR);
                }
            }
        }
    }
}

/// The warning printed for one rule under the `warn` policy.
pub(crate) fn warning_line(rule: &RuntimePlaceholderRule) -> String {
    let id = rule
        .id
        .as_deref()
        .map(|id| format!(" ({id})"))
        .unwrap_or_default();
    format!(
        "warning: rule '{}'{id} fills {} from event fields at match time; an event without those fields does not match the item. Define them with a value_placeholders pipeline to use fixed values, or pass --runtime-placeholders allow to silence this.",
        rule.title,
        format_placeholders(&rule.placeholders)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warning_names_the_rule_and_placeholders() {
        let rule = RuntimePlaceholderRule {
            title: "Known DCs".to_string(),
            id: Some("abc".to_string()),
            placeholders: vec!["a".to_string(), "b".to_string()],
        };
        assert_eq!(
            warning_line(&rule),
            "warning: rule 'Known DCs' (abc) fills %a%, %b% from event fields at match time; an event without those fields does not match the item. Define them with a value_placeholders pipeline to use fixed values, or pass --runtime-placeholders allow to silence this."
        );
        let no_id = RuntimePlaceholderRule { id: None, ..rule };
        assert!(warning_line(&no_id).starts_with("warning: rule 'Known DCs' fills %a%"));
    }

    #[test]
    fn policies_parse() {
        assert_eq!(
            RuntimePlaceholderPolicy::parse_or_exit("allow"),
            RuntimePlaceholderPolicy::Allow
        );
        assert!(RuntimePlaceholderPolicy::parse_or_exit("reject").rejects());
        assert_eq!(
            RuntimePlaceholderPolicy::default(),
            RuntimePlaceholderPolicy::Warn
        );
    }
}
