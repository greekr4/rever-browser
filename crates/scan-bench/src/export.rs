//! The export lane's verifier: `scan-bench export <run folder>`. It makes a CLI
//! client and an MCP server from the run folder's `shelf/`, proves them against the
//! copy, prints `cli OK/TOTAL` and `mcp OK/TOTAL`, and records both with
//! [`crate::apiscan::record_export`]. The crate's README says what a run folder
//! holds. The module is the export lane's to write.

/// `export <run folder> [flags]`.
pub fn export(args: &[String]) -> Result<(), String> {
    let _ = args;
    Err(
        "scan-bench export is not built yet. It is written in crates/scan-bench/src/export.rs"
            .to_owned(),
    )
}
