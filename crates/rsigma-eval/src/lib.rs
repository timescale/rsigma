//! # rsigma-eval
//!
//! Evaluator for Sigma detection and correlation rules.
//!
//! This crate consumes the AST produced by [`rsigma_parser`] and evaluates it
//! against events in real time using a compile-then-evaluate model.
//!
//! ## Architecture
//!
//! - **Detection rules** (stateless): compiled once into optimized matchers,
//!   each event is matched with zero allocation on the hot path.
//! - **Correlation rules** (stateful): time-windowed aggregation over detection
//!   matches, supporting `event_count`, `value_count`, `temporal`,
//!   `temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`,
//!   and `value_median`.
//!
//! ## Quick Start — Detection Only
//!
//! ```rust
//! use rsigma_parser::parse_sigma_yaml;
//! use rsigma_eval::Engine;
//! use rsigma_eval::event::JsonEvent;
//! use serde_json::json;
//!
//! let yaml = r#"
//! title: Detect Whoami
//! logsource:
//!     product: windows
//!     category: process_creation
//! detection:
//!     selection:
//!         CommandLine|contains: 'whoami'
//!     condition: selection
//! level: medium
//! "#;
//!
//! let collection = parse_sigma_yaml(yaml).unwrap();
//! let mut engine = Engine::new();
//! engine.add_collection(&collection).unwrap();
//!
//! let event_val = json!({"CommandLine": "cmd /c whoami"});
//! let event = JsonEvent::borrow(&event_val);
//! let matches = engine.evaluate(&event);
//! assert_eq!(matches.len(), 1);
//! ```
//!
//! ## Quick Start — With Correlations
//!
//! ```rust
//! use rsigma_parser::parse_sigma_yaml;
//! use rsigma_eval::{CorrelationEngine, CorrelationConfig};
//! use rsigma_eval::event::JsonEvent;
//! use serde_json::json;
//!
//! let yaml = r#"
//! title: Login
//! id: login-rule
//! logsource:
//!     category: auth
//! detection:
//!     selection:
//!         EventType: login
//!     condition: selection
//! ---
//! title: Many Logins
//! correlation:
//!     type: event_count
//!     rules:
//!         - login-rule
//!     group-by:
//!         - User
//!     timespan: 60s
//!     condition:
//!         gte: 3
//! level: high
//! "#;
//!
//! let collection = parse_sigma_yaml(yaml).unwrap();
//! let mut engine = CorrelationEngine::new(CorrelationConfig::default());
//! engine.add_collection(&collection).unwrap();
//!
//! for i in 0..3 {
//!     let v = json!({"EventType": "login", "User": "admin"});
//!     let event = JsonEvent::borrow(&v);
//!     let result = engine.process_event_at(&event, 1000 + i);
//!     if i == 2 {
//!         let correlations = result.iter().filter(|r| r.is_correlation()).count();
//!         assert_eq!(correlations, 1);
//!     }
//! }
//! ```

mod candidate_index;
pub mod compiler;
mod condition;
pub mod correlation;
pub mod correlation_engine;
pub mod engine;
pub mod error;
pub mod event;
pub mod exemplar;
pub mod explain;
pub mod field_observer;
pub mod fields;
mod key_shape;
pub mod lint;
pub mod logsource;
pub mod lower_document;
pub mod matcher;
mod parallel;
#[cfg(feature = "parallel")]
pub use parallel::init_detection_pool;
pub mod pipeline;
pub mod result;
pub mod router;
pub mod rule_draft;
pub mod rule_metadata;
pub mod rule_tune;
pub mod rulesets;
pub mod schema;
pub mod schema_discovery;
pub mod source_key;
pub mod tenant;
mod timestamp;
mod witness;

// Re-export the most commonly used types and functions at crate root
pub use compiler::{
    BudgetRunOut, CompiledDetection, CompiledDetectionItem, CompiledFilter, CompiledRule,
    RuntimePlaceholderRule, compile_rule, compile_to_compiled, evaluate_rule,
};
pub use correlation::{
    CancelledRecord, CompiledCondition, CompiledCorrelation, Deadman, EventBuffer, EventRef,
    EventRefBuffer, FiredRecord, GroupByField, GroupKey, Obligation, WindowState,
};
pub use correlation_engine::{
    AbsenceCounters, CorrelationAction, CorrelationConfig, CorrelationCounters, CorrelationEngine,
    CorrelationEventMode, CorrelationInfo, CorrelationSnapshot, CorrelationStateSnapshot,
    DEFAULT_MAX_FUTURE_SKEW_SECS, DEFAULT_MAX_GROUP_ENTRIES, DEFAULT_MAX_MAINTENANCE_DURATION,
    DEFAULT_MAX_MAINTENANCE_WINDOWS, GroupKeyPart, GroupStateInfo, ImportStats,
    MAX_MAINTENANCE_REQUEST_BYTES, MaintenanceError, MaintenanceFile, MaintenanceOrigin,
    MaintenanceRequest, MaintenanceRequestError, MaintenanceSchedule, MaintenanceWindow,
    ProcessResult, TenantStateSnapshot, TimestampFallback, parse_maintenance_file,
};
pub use engine::{Engine, MAX_FILTERS_PER_RULE, apply_filters};
pub use error::{EvalError, Result};
pub use event::{
    Event, EventValue, FieldKeyBudget, FieldKeyOverflow, JsonEvent, KvEvent, MapEvent, MappedEvent,
    PlainEvent, json_field,
};
pub use exemplar::{
    ExemplarReport, ExemplarResult, ExemplarRunError, MissingExemplars, run_exemplars,
};
pub use explain::{
    ArrayEmptyReason, ArrayMemberTrace, ConditionTrace, DetectionTrace, ItemTrace, MatchReason,
    RuleExplanation, SelectionBranch, explain_rule,
};
pub use field_observer::{FieldCoverage, FieldObservation, FieldObservationEntry, FieldObserver};
pub use fields::{FieldOrigin, FieldSource, RuleFieldSet};
pub use logsource::{ExtractLogSource, LogSourceExtractor};
pub use lower_document::{LowerFailure, LowerFailureKind, LowerOutput, lower_document};
pub use matcher::{CompiledMatcher, MatchDescriptor};
pub use pipeline::{
    MAX_PIPELINE_FILE_BYTES, MAX_PLACEHOLDER_COMBINATIONS, MAX_PLACEHOLDER_VALUES_PER_RULE,
    Pipeline, PipelineState, TransformationItem, TransformedRule, apply_pipelines,
    apply_pipelines_to_correlation_from, apply_pipelines_with_state,
    apply_pipelines_with_state_from,
    builtin::{
        builtin_names as builtin_pipeline_names, builtin_yaml,
        resolve_builtin as resolve_builtin_pipeline,
    },
    merge_pipelines, parse_pipeline, parse_pipeline_file, parse_sources, parse_sources_dir,
    parse_sources_dir_with, parse_sources_file, parse_transformation_items, transform_collection,
    transform_rule, validate_source_refs,
};
pub use result::{
    AbsenceDetail, AbsenceStatus, CorrelationBody, DetectionBody, Evaluation, EvaluationResult,
    EventSource, FieldMatch, MatchDetailLevel, MatcherKind, ProcessResultExt, ResultBody,
    RuleHeader,
};
pub use router::{RouteOutcome, RouteResult, SchemaPruning, SchemaRouter};
pub use rule_draft::{
    DraftConfig, DraftError, DraftFieldReport, DraftReport, Stability, ValueDraftSpec,
    ValueSelection, draft_rule, draft_rule_from_values,
};
pub use rule_metadata::{RuleBundleMetadata, RuleIdentity, RuleKind, RuleMetadataLookup};
pub use rule_tune::{
    TuneConfig, TuneError, TuneExpectationDiff, TuneFieldDisposition, TuneFieldReport, TuneReport,
    TuneSelectionReport, TuneVerification, tune_rule,
};
pub use rulesets::{
    CorrelationIntrospection, RouteCounts, RulesetEngines, RulesetEnginesError, RulesetStats,
    RulesetUnit, UnitEngine, ruleset_admits_tenant, ruleset_visible_to,
};
pub use schema::{
    FieldValueConfig, OnUnknown, PredicateOutcome, RouteDecision, RoutingConfig, RoutingPlan,
    SchemaAliases, SchemaBinding, SchemaClassifier, SchemaCountEntry, SchemaError,
    SchemaExplanation, SchemaMatch, SchemaObservation, SchemaObserver, SchemaPredicate,
    SchemaPredicateConfig, SchemaSignature, SchemaSignatureConfig, SchemaSignaturesFile,
    SignatureExplanation, UnknownShapeEntry, builtin_schema_names, load_schema_config,
    load_schema_signatures, parse_schema_config, parse_schema_signatures, validate_schema_config,
};
pub use schema_discovery::{
    CandidateSource, DiscoveryCandidate, DiscoveryConfig, DiscoveryReport, DiscoveryStats,
    FieldProfile, cluster_count, mine_events, mine_shapes,
};
pub use source_key::{LogSourceKey, SourceKey};
pub use tenant::{TenantId, TenantIdError, tenant_at};
