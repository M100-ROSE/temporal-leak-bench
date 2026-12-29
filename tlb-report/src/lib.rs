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

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Verdict;

    fn manifest() -> PipelineManifest {
        serde_json::from_str(
            r#"{
                "schema_version": 1,
                "task": { "preset": "historical_replay", "comparison": "strict" },
                "sources": [],
                "operators": [],
                "models": [],
                "decisions": [ { "id": "dec1", "time": 100, "features": [] } ]
            }"#,
        )
        .unwrap()
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("tlb-report-{}-{}.json", name, std::process::id()))
    }

    #[test]
    fn new_and_generate_keep_fields() {
        let report = Report::new(
            manifest(),
            vec![Finding {
                class: "L1".into(),
                verdict: Verdict::Violation,
                decision_id: Some("dec1".into()),
            }],
        );
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.manifest.decisions.len(), 1);

        let generated = generate_report(manifest(), vec![]);
        assert!(generated.findings.is_empty());
    }

    #[test]
    fn to_json_roundtrips_into_report() {
        let report = Report::new(
            manifest(),
            vec![Finding {
                class: "L5".into(),
                verdict: Verdict::StructuralProof,
                decision_id: Some("dec1".into()),
            }],
        );
        let json = report.to_json().unwrap();
        assert!(json.contains("\"StructuralProof\""));
        let back: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(back.schema_version, 1);
        assert_eq!(back.findings.len(), 1);
        assert_eq!(back.findings[0].class, "L5");
        assert_eq!(back.findings[0].verdict, Verdict::StructuralProof);
    }

    #[test]
    fn report_rejects_unknown_fields() {
        let json = r#"{"schema_version":1,"manifest":null,"findings":[],"extra":1}"#;
        assert!(serde_json::from_str::<Report>(json).is_err());
    }

    #[test]
    fn markdown_lists_findings_with_verdict_display() {
        let report = Report::new(
            manifest(),
            vec![
                Finding {
                    class: "L1".into(),
                    verdict: Verdict::Violation,
                    decision_id: Some("dec1".into()),
                },
                Finding {
                    class: "L5".into(),
                    verdict: Verdict::StructuralProof,
                    decision_id: None,
                },
                Finding {
                    class: "L3".into(),
                    verdict: Verdict::Indeterminate,
                    decision_id: Some("dec1".into()),
                },
            ],
        );
        let md = report.to_markdown();
        assert!(md.starts_with("# Temporal Leak Bench Report"));
        assert!(md.contains("- L1: FAIL\n"));
        assert!(md.contains("- L5: PROOF\n"));
        assert!(md.contains("- L3: IND\n"));
    }

    #[test]
    fn markdown_without_findings_is_only_header() {
        let report = Report::new(manifest(), vec![]);
        let md = report.to_markdown();
        assert_eq!(md, "# Temporal Leak Bench Report\n\n");
    }

    #[test]
    fn save_report_then_load_manifest_roundtrip() {
        let report_path = temp_path("save");
        let manifest_src_path = temp_path("manifest");
        let json = serde_json::to_string(&manifest()).unwrap();
        std::fs::write(&manifest_src_path, &json).unwrap();

        let loaded = load_manifest(manifest_src_path.to_str().unwrap()).unwrap();
        let report = Report::new(loaded, vec![]);
        save_report(&report, report_path.to_str().unwrap()).unwrap();

        let saved = std::fs::read_to_string(&report_path).unwrap();
        let parsed: Report = serde_json::from_str(&saved).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.manifest.decisions[0].id, "dec1");

        let _ = std::fs::remove_file(&report_path);
        let _ = std::fs::remove_file(&manifest_src_path);
    }

    #[test]
    fn load_manifest_reports_errors() {
        let missing = load_manifest("/this/path/does/not/exist.json");
        assert!(missing.is_err());

        let bad_path = temp_path("bad");
        std::fs::write(&bad_path, "{ not valid json").unwrap();
        let bad = load_manifest(bad_path.to_str().unwrap());
        assert!(bad.is_err());
        let _ = std::fs::remove_file(&bad_path);
    }

    #[test]
    fn save_report_to_missing_directory_errors() {
        let report = Report::new(manifest(), vec![]);
        let path = std::env::temp_dir()
            .join(format!("tlb-report-missing-{}", std::process::id()))
            .join("nested")
            .join("report.json");
        let result = save_report(&report, path.to_str().unwrap());
        assert!(result.is_err());
    }
}
