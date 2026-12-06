use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConvertError {
    #[error("backend does not support modifier: {0}")]
    UnsupportedModifier(String),

    #[error("backend does not support keyword/unbound detection")]
    UnsupportedKeyword,

    #[error("backend does not support array object-scope matching (field[any]/field[all])")]
    UnsupportedArrayMatching,

    #[error("backend does not support correlation type: {0}")]
    UnsupportedCorrelation(String),

    #[error("backend requires a processing pipeline")]
    PipelineRequired,

    #[error("field name is required but missing")]
    MissingFieldName,

    #[error("unsupported value type: {0}")]
    UnsupportedValue(String),

    #[error("CIDR parse error: {0}")]
    CidrParse(String),

    #[error("regex error: {0}")]
    Regex(String),

    #[error("rule conversion failed: {0}")]
    RuleConversion(String),

    #[error("query parse error: {0}")]
    QueryParse(String),

    #[error("unsupported query construct: {0}")]
    UnsupportedConstruct(String),

    #[error("invalid SQL identifier: {0}")]
    InvalidIdentifier(String),

    #[error("invalid `fields` entry {entry:?}: {reason}")]
    InvalidSelectField { entry: String, reason: String },

    #[error("query template placeholder {{{placeholder}}}: {reason}")]
    InvalidQueryTemplate { placeholder: String, reason: String },

    #[error("pipeline error: {0}")]
    Pipeline(#[from] rsigma_eval::error::EvalError),

    #[error("rule '{rule}': rsigma.pipeline_state must be a mapping of state keys, found {found}")]
    InvalidPipelineState { rule: String, found: String },

    /// `expand` placeholders the pipelines left unresolved. Conversion
    /// cannot fill them from event fields at match time.
    #[error(
        "unresolved placeholder(s) {} in {}; define them with a value_placeholders or wildcard_placeholders pipeline, since conversion cannot fill them from event fields",
        rsigma_eval::error::format_placeholders(placeholders),
        locations.join(", ")
    )]
    UnresolvedPlaceholder {
        /// The placeholder names, sorted.
        placeholders: Vec<String>,
        /// Where they occur, such as `field 'F' in selection 'sel'`.
        locations: Vec<String>,
    },
}

pub type Result<T> = std::result::Result<T, ConvertError>;
