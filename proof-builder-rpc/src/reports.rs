//! Fleet proof reports: one JSON file per finished proof in `FLEET_PROOF_REPORTS`, which
//! the Fleet node agent reads, forwards and deletes. Without the variable nothing is
//! written. A failed write is logged and never affects proving.

use proof_builder::ProofRequest;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub(crate) const ENV_PROOF_REPORTS: &str = "FLEET_PROOF_REPORTS";

#[derive(Debug, Serialize)]
pub(crate) struct Report<'a> {
    pub id: String,
    pub program: &'a str,
    pub kind: &'static str,
    pub ziren: &'static str,
    pub state: &'static str,
    pub cycles: u64,
    pub prove_ms: u64,
    pub finished_ms: u64,
}

impl<'a> Report<'a> {
    /// A succeeded proof is `<program>-<key>`, so a proof redone after a crash is one job.
    /// A failed attempt carries its finish time, so a later success of the same batch is
    /// still recorded.
    pub(crate) fn new(
        program: &'a str,
        key: &str,
        succeeded: bool,
        cycles: u64,
        prove_ms: u64,
    ) -> Self {
        let finished_ms = UNIX_EPOCH.elapsed().map_or(0, |time| time.as_millis() as u64);
        let id = if succeeded {
            format!("{program}-{key}")
        } else {
            format!("{program}-{key}-failed-{finished_ms}")
        };
        let id: String = id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || "_.+-".contains(c) { c } else { '_' })
            .take(128)
            .collect();
        Self {
            id,
            program,
            kind: "groth16",
            ziren: zkm_sdk::ZKM_CIRCUIT_VERSION,
            state: if succeeded { "succeeded" } else { "failed" },
            cycles,
            prove_ms,
            finished_ms,
        }
    }
}

/// The request's batch or task: the first block of a chain batch, or the output file's
/// name (task index or graph id) of an on-demand proof.
pub(crate) fn report_key(ctx: &ProofRequest) -> String {
    let stem = |path: &str| {
        Path::new(path).file_stem().map_or_else(String::new, |s| s.to_string_lossy().into_owned())
    };
    match ctx {
        ProofRequest::HeaderChainProofRequest { start, .. } => start.to_string(),
        ProofRequest::StateChainProofRequest { start, .. } => start.to_string(),
        ProofRequest::CommitChainProofRequest { commits, .. } => {
            commits.first().map_or(0, |commit| commit.block_height).to_string()
        }
        ProofRequest::WatchtowerProofRequest { output, .. }
        | ProofRequest::OperatorProofRequest { output, .. } => stem(output),
    }
}

/// Writes `report` when `FLEET_PROOF_REPORTS` names a directory.
pub(crate) fn submit(report: &Report<'_>) {
    let Some(dir) = std::env::var_os(ENV_PROOF_REPORTS).filter(|dir| !dir.is_empty()) else {
        return;
    };
    if let Err(error) = write_report(&PathBuf::from(dir), report) {
        tracing::warn!(id = report.id, "failed to write the Fleet proof report: {error:#}");
    }
}

/// Writes under a temporary name and renames, so the agent never reads a partial file.
fn write_report(dir: &Path, report: &Report<'_>) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".{}.tmp", report.id));
    std::fs::write(&temp, serde_json::to_vec(report)?)?;
    std::fs::rename(&temp, dir.join(format!("{}.json", report.id)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_report() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("reports");
        let report = Report::new("header-chain", "21000", true, 812, 41);
        write_report(&dir, &report).unwrap();

        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["header-chain-21000.json"]);
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join(&names[0])).unwrap()).unwrap();
        assert_eq!(json["id"], "header-chain-21000");
        assert_eq!(json["program"], "header-chain");
        assert_eq!(json["kind"], "groth16");
        assert_eq!(json["ziren"], zkm_sdk::ZKM_CIRCUIT_VERSION);
        assert_eq!(json["state"], "succeeded");
        assert_eq!((json["cycles"].as_u64(), json["prove_ms"].as_u64()), (Some(812), Some(41)));
        assert!(json["finished_ms"].as_u64().unwrap() > 0);

        // A failed attempt gets its own id; disallowed characters become '_'.
        let failed = Report::new("operator-chain", "a b", false, 0, 7);
        assert!(failed.id.starts_with("operator-chain-a_b-failed-"));
        assert_eq!(failed.state, "failed");
    }
}
