//! The maintenance window file loaded by `engine eval` and `engine daemon`.

use std::path::Path;

pub use rsigma_eval::MaintenanceFile;

/// Load and validate a maintenance file.
pub fn load_maintenance_file(path: &Path) -> Result<MaintenanceFile, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    rsigma_eval::parse_maintenance_file(&text)
        .map_err(|error| format!("invalid {}: {error}", path.display()))
}
