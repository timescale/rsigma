use std::fmt;

use serde::Serialize;
use thiserror::Error;

/// Source location within a Sigma document.
///
/// Attached to parse errors when position information is available
/// (e.g. from pest parse failures). Line and column are 1-indexed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SourceLocation {
    pub line: u32,
    pub col: u32,
}

impl fmt::Display for SourceLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

/// Errors that can occur during Sigma rule parsing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SigmaParserError {
    #[error("YAML parsing error: {0}")]
    Yaml(#[from] yaml_serde::Error),

    #[error("{}", format_with_location(.0, .1))]
    Condition(String, Option<SourceLocation>),

    #[error("Unknown modifier '{0}'")]
    UnknownModifier(String),

    #[error("Modifier '{0}' is applied more than once")]
    DuplicateModifier(String),

    /// Reserved when a user writes `field|not: value` or
    /// `field|contains|not: value` as if `not` were a value modifier.
    /// Sigma does not support a `|not` modifier; negation is expressed at
    /// the condition level (`not selection` or `selection and not filter`).
    #[error(
        "`not` is not a value modifier in Sigma; express negation in the \
         condition (e.g. `not selection`) or move the inverted check into a \
         separate detection used as a filter (e.g. `selection and not other`)"
    )]
    NotIsNotAModifier,

    #[error("Invalid field specification: {0}")]
    InvalidFieldSpec(String),

    #[error("Invalid modifier combination: {0}")]
    InvalidModifiers(String),

    #[error("Invalid rule: {0}")]
    InvalidRule(String),

    #[error("Missing required field '{0}'")]
    MissingField(String),

    #[error("Invalid detection: {0}")]
    InvalidDetection(String),

    /// The `|windash` variants of a rule or filter exceed the expansion
    /// budget (see [`check_windash_budget`](crate::validate::check_windash_budget)).
    #[error("Invalid detection: {0}")]
    WindashBudget(String),

    #[error("Invalid correlation rule: {0}")]
    InvalidCorrelation(String),

    #[error("Invalid timespan '{0}'")]
    InvalidTimespan(String),

    #[error("Invalid value: {0}")]
    InvalidValue(String),

    #[error("Invalid collection action '{0}'")]
    InvalidAction(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("YAML merge exceeds maximum depth ({0})")]
    MergeTooDeep(usize),

    #[error("Condition string too long ({0} bytes, max {1})")]
    ConditionTooLong(usize, usize),

    #[error("{}", format_with_location(.0, .1))]
    IrDocument(String, Option<SourceLocation>),
}

/// The variant of a [`SigmaParserError`], without its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SigmaParserErrorKind {
    Yaml,
    Condition,
    UnknownModifier,
    DuplicateModifier,
    NotIsNotAModifier,
    InvalidFieldSpec,
    InvalidModifiers,
    InvalidRule,
    MissingField,
    InvalidDetection,
    WindashBudget,
    InvalidCorrelation,
    InvalidTimespan,
    InvalidValue,
    InvalidAction,
    Io,
    MergeTooDeep,
    ConditionTooLong,
    IrDocument,
}

impl SigmaParserError {
    /// Returns the source location if this error variant carries one.
    pub fn location(&self) -> Option<SourceLocation> {
        match self {
            SigmaParserError::Condition(_, loc) => *loc,
            SigmaParserError::IrDocument(_, loc) => *loc,
            _ => None,
        }
    }

    /// The variant of this error, without its payload.
    pub fn kind(&self) -> SigmaParserErrorKind {
        use SigmaParserErrorKind as K;
        match self {
            SigmaParserError::Yaml(_) => K::Yaml,
            SigmaParserError::Condition(..) => K::Condition,
            SigmaParserError::UnknownModifier(_) => K::UnknownModifier,
            SigmaParserError::DuplicateModifier(_) => K::DuplicateModifier,
            SigmaParserError::NotIsNotAModifier => K::NotIsNotAModifier,
            SigmaParserError::InvalidFieldSpec(_) => K::InvalidFieldSpec,
            SigmaParserError::InvalidModifiers(_) => K::InvalidModifiers,
            SigmaParserError::InvalidRule(_) => K::InvalidRule,
            SigmaParserError::MissingField(_) => K::MissingField,
            SigmaParserError::InvalidDetection(_) => K::InvalidDetection,
            SigmaParserError::WindashBudget(_) => K::WindashBudget,
            SigmaParserError::InvalidCorrelation(_) => K::InvalidCorrelation,
            SigmaParserError::InvalidTimespan(_) => K::InvalidTimespan,
            SigmaParserError::InvalidValue(_) => K::InvalidValue,
            SigmaParserError::InvalidAction(_) => K::InvalidAction,
            SigmaParserError::Io(_) => K::Io,
            SigmaParserError::MergeTooDeep(_) => K::MergeTooDeep,
            SigmaParserError::ConditionTooLong(..) => K::ConditionTooLong,
            SigmaParserError::IrDocument(..) => K::IrDocument,
        }
    }
}

fn format_with_location(msg: &str, loc: &Option<SourceLocation>) -> String {
    match loc {
        Some(loc) => format!("Condition parse error at {loc}: {msg}"),
        None => format!("Condition parse error: {msg}"),
    }
}

pub type Result<T> = std::result::Result<T, SigmaParserError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ir_document_error_kind_and_location() {
        let error = SigmaParserError::IrDocument(
            "invalid IR document JSON: expected value".to_string(),
            Some(SourceLocation { line: 3, col: 7 }),
        );
        assert_eq!(error.kind(), SigmaParserErrorKind::IrDocument);
        assert_eq!(error.location(), Some(SourceLocation { line: 3, col: 7 }));
        let message = error.to_string();
        assert!(message.contains("invalid IR document JSON"), "{message}");
        assert!(message.contains("3:7"), "{message}");

        let without_location = SigmaParserError::IrDocument("no position".to_string(), None);
        assert_eq!(without_location.location(), None);
        assert!(without_location.to_string().contains("no position"));
    }
}
