//! Error types for the lowering pipeline.

#[derive(Debug, thiserror::Error)]
pub enum IrError {
    #[error("lowering error: {0}")]
    Lowering(String),

    #[error("unknown detection identifier: {0}")]
    UnknownDetection(String),

    #[error("invalid modifier combination: {0}")]
    InvalidModifiers(String),

    /// The `|windash` variants of a rule, filter, detection, or detection
    /// item exceed the expansion budget.
    #[error("invalid detection: {0}")]
    WindashBudget(String),

    #[error("incompatible value for modifier: {0}")]
    IncompatibleValue(String),

    #[error("expected numeric value: {0}")]
    ExpectedNumeric(String),

    #[error("selector '{0}' matches no detection identifier")]
    NoSelectorMatches(String),

    #[error("custom attribute {0:?} could not be projected: {1}")]
    CustomAttribute(String, String),

    #[error("parser error in IR context: {0}")]
    Parser(#[from] rsigma_parser::SigmaParserError),
}
