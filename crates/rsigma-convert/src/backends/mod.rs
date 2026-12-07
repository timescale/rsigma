pub mod fibratus;
pub mod lynxdb;
pub mod postgres;
pub(crate) mod regex_bounds;
pub mod test;

use std::collections::HashMap;

use crate::Backend;

/// Canonical names of the targets rsigma converts natively, for listings and
/// error messages. Aliases (`postgresql`, `pg`) and the internal test backends
/// are accepted by [`native_backend`] but intentionally not advertised.
pub const NATIVE_TARGETS: &[&str] = &["postgres", "lynxdb", "fibratus"];

/// The internal test backends [`native_backend`] also resolves. Hosts that
/// expose only production targets, such as the MCP server, refuse these.
pub const TEST_TARGETS: &[&str] = &["test", "test_mandatory_pipeline"];

/// Return the native backend for `target`, or `None` when rsigma has no native
/// backend for it, in which case conversion is delegated to sigma-cli.
///
/// # Examples
///
/// ```
/// use std::collections::HashMap;
/// use rsigma_convert::backends::native_backend;
///
/// let backend = native_backend("postgres", &HashMap::new()).unwrap();
/// assert_eq!(backend.name(), "postgres");
/// assert!(native_backend("splunk", &HashMap::new()).is_none());
/// ```
pub fn native_backend(target: &str, options: &HashMap<String, String>) -> Option<Box<dyn Backend>> {
    match target {
        "postgres" | "postgresql" | "pg" => {
            Some(Box::new(postgres::PostgresBackend::from_options(options)))
        }
        "lynxdb" => Some(Box::new(lynxdb::LynxDbBackend::from_options(options))),
        "fibratus" => Some(Box::new(fibratus::FibratusBackend::from_options(options))),
        "test" => Some(Box::new(test::TextQueryTestBackend::new())),
        "test_mandatory_pipeline" => Some(Box::new(test::MandatoryPipelineTestBackend::new())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_backend_resolves_names_and_aliases() {
        for target in ["postgres", "postgresql", "pg"] {
            let backend = native_backend(target, &HashMap::new()).unwrap();
            assert_eq!(backend.name(), "postgres");
        }
        assert_eq!(
            native_backend("lynxdb", &HashMap::new()).unwrap().name(),
            "lynxdb"
        );
        assert_eq!(
            native_backend("fibratus", &HashMap::new()).unwrap().name(),
            "fibratus"
        );
        assert_eq!(
            native_backend("test", &HashMap::new()).unwrap().name(),
            "test"
        );
        assert_eq!(
            native_backend("test_mandatory_pipeline", &HashMap::new())
                .unwrap()
                .name(),
            "test_mandatory_pipeline"
        );
    }

    #[test]
    fn native_targets_all_resolve() {
        for target in NATIVE_TARGETS {
            assert!(
                native_backend(target, &HashMap::new()).is_some(),
                "target {target} should resolve"
            );
        }
    }

    #[test]
    fn test_targets_resolve_and_are_not_advertised() {
        for target in TEST_TARGETS {
            assert!(native_backend(target, &HashMap::new()).is_some());
            assert!(!NATIVE_TARGETS.contains(target));
        }
    }

    #[test]
    fn native_backend_unknown_is_none() {
        assert!(native_backend("splunk", &HashMap::new()).is_none());
        assert!(native_backend("", &HashMap::new()).is_none());
    }
}
