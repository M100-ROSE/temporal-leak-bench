use serde::{Deserialize, Serialize};
use tlb_core::Finding;
use tlb_manifest::PipelineManifest;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema_version: u32,
    pub manifest: PipelineManifest,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn new(manifest: PipelineManifest, findings: Vec<Finding>) -> Self {
        Self {
            schema_version: 1,
            manifest,
            findings,
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        s.push_str("# Temporal Leak Bench Report\n\n");
        for f in &self.findings {
            s.push_str(&format!("- {}: {}\n", f.class, f.verdict));
        }
        s
    }
}

pub fn generate_report(manifest: PipelineManifest, findings: Vec<Finding>) -> Report {
    Report::new(manifest, findings)
}

pub fn load_manifest(path: &str) -> Result<PipelineManifest, String> {
    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&content).map_err(|e| e.to_string())
}

pub fn save_report(report: &Report, path: &str) -> Result<(), String> {
    let json = report.to_json().map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}
