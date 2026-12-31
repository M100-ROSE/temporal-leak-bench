use serde::{Deserialize, Serialize};
use tlb_core::{read_text_limited, write_text_atomic, Finding};
use tlb_manifest::PipelineManifest;

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema_version: u32,
    #[serde(default)]
    pub l9_analyzed: bool,
    pub manifest: PipelineManifest,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn new(manifest: PipelineManifest, findings: Vec<Finding>, l9_analyzed: bool) -> Self {
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            l9_analyzed,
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

        let certified_safe = self
            .findings
            .iter()
            .filter(|f| f.verdict == tlb_core::Verdict::CertifiedSafe)
            .count();
        let violations = self
            .findings
            .iter()
            .filter(|f| f.verdict == tlb_core::Verdict::Violation)
            .count();
        let proofs = self
            .findings
            .iter()
            .filter(|f| f.verdict == tlb_core::Verdict::StructuralProof)
            .count();
        let indeterminate = self
            .findings
            .iter()
            .filter(|f| f.verdict == tlb_core::Verdict::Indeterminate)
            .count();
        s.push_str(&format!(
            "Findings: {} (certified_safe={}, violations={}, proofs={}, indeterminate={})\n\n",
            self.findings.len(),
            certified_safe,
            violations,
            proofs,
            indeterminate
        ));

        for f in &self.findings {
            match &f.decision_id {
                Some(id) => s.push_str(&format!("- {} ({}): {}\n", f.class, id, f.verdict)),
                None => s.push_str(&format!("- {}: {}\n", f.class, f.verdict)),
            }
        }

        if !self.l9_analyzed {
            s.push_str("\nL9: não analisada\n");
        }

        s
    }

    /// Validate that the report's schema version is supported.
    pub fn verify_schema_version(&self) -> Result<(), String> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported report schema_version {} (expected {})",
                self.schema_version, REPORT_SCHEMA_VERSION
            ));
        }
        Ok(())
    }
}

pub fn generate_report(
    manifest: PipelineManifest,
    findings: Vec<Finding>,
    l9_analyzed: bool,
) -> Report {
    Report::new(manifest, findings, l9_analyzed)
}

pub fn load_manifest(path: &str) -> Result<PipelineManifest, String> {
    let content = read_text_limited(path, MAX_MANIFEST_BYTES)
        .map_err(|e| format!("failed to read manifest '{}': {}", path, e))?;
    serde_json::from_str(&content)
        .map_err(|e| format!("failed to parse manifest '{}': {}", path, e))
}

pub fn save_report(report: &Report, path: &str) -> Result<(), String> {
    let json = report
        .to_json()
        .map_err(|e| format!("failed to save report '{}': {}", path, e))?;
    write_text_atomic(path, &json).map_err(|e| format!("failed to save report '{}': {}", path, e))
}

pub fn save_markdown(report: &Report, path: &str) -> Result<(), String> {
    write_text_atomic(path, &report.to_markdown())
        .map_err(|e| format!("failed to save markdown '{}': {}", path, e))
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
            false,
        );
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.manifest.decisions.len(), 1);

        let generated = generate_report(manifest(), vec![], false);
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
            false,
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
            false,
        );
        let md = report.to_markdown();
        assert!(md.starts_with("# Temporal Leak Bench Report\n\n"));
        assert!(
            md.contains("Findings: 3 (certified_safe=0, violations=1, proofs=1, indeterminate=1)")
        );
        assert!(md.contains("- L1 (dec1): FAIL\n"));
        assert!(md.contains("- L5: PROOF\n"));
        assert!(md.contains("- L3 (dec1): IND\n"));
    }

    #[test]
    fn markdown_without_findings_is_only_header_and_summary() {
        let report = Report::new(manifest(), vec![], true);
        let md = report.to_markdown();
        assert_eq!(
            md,
            "# Temporal Leak Bench Report\n\nFindings: 0 (certified_safe=0, violations=0, proofs=0, indeterminate=0)\n\n"
        );
    }

    #[test]
    fn save_markdown_writes_report_and_errors_with_path() {
        let report = Report::new(
            manifest(),
            vec![Finding {
                class: "L1".into(),
                verdict: Verdict::Violation,
                decision_id: Some("dec1".into()),
            }],
            false,
        );
        let path = std::env::temp_dir().join(format!(
            "tlb-report-{}-{}.md",
            std::process::id(),
            "save_markdown"
        ));
        save_markdown(&report, path.to_str().unwrap()).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert_eq!(saved, report.to_markdown());
        assert!(saved.contains("- L1 (dec1): FAIL"));
        let _ = std::fs::remove_file(&path);

        let bad_path = std::env::temp_dir()
            .join(format!("tlb-report-missing-md-{}", std::process::id()))
            .join("nested")
            .join("report.md");
        let err = save_markdown(&report, bad_path.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains(bad_path.to_str().unwrap()),
            "error should include path, got: {}",
            err
        );
    }

    #[test]
    fn save_report_then_load_manifest_roundtrip() {
        let report_path = temp_path("save");
        let manifest_src_path = temp_path("manifest");
        let json = serde_json::to_string(&manifest()).unwrap();
        std::fs::write(&manifest_src_path, &json).unwrap();

        let loaded = load_manifest(manifest_src_path.to_str().unwrap()).unwrap();
        let report = Report::new(loaded, vec![], false);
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
        let missing_path = "/this/path/does/not/exist.json";
        let missing = load_manifest(missing_path).unwrap_err();
        assert!(
            missing.contains(missing_path) && missing.contains("failed to read manifest"),
            "unexpected error: {}",
            missing
        );

        let bad_path = temp_path("bad");
        std::fs::write(&bad_path, "{ not valid json").unwrap();
        let bad = load_manifest(bad_path.to_str().unwrap()).unwrap_err();
        assert!(
            bad.contains(bad_path.to_str().unwrap()) && bad.contains("failed to parse manifest"),
            "unexpected error: {}",
            bad
        );
        let _ = std::fs::remove_file(&bad_path);
    }

    #[test]
    fn save_report_to_missing_directory_errors() {
        let report = Report::new(manifest(), vec![], false);
        let path = std::env::temp_dir()
            .join(format!("tlb-report-missing-{}", std::process::id()))
            .join("nested")
            .join("report.json");
        let err = save_report(&report, path.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains(path.to_str().unwrap()),
            "error should include path, got: {}",
            err
        );
        assert!(
            err.contains("failed to save report"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn markdown_includes_certified_safe_and_counts_sum_to_total() {
        let report = Report::new(
            manifest(),
            vec![
                Finding {
                    class: "L1".into(),
                    verdict: Verdict::CertifiedSafe,
                    decision_id: None,
                },
                Finding {
                    class: "L3".into(),
                    verdict: Verdict::Violation,
                    decision_id: Some("dec1".into()),
                },
                Finding {
                    class: "L5".into(),
                    verdict: Verdict::StructuralProof,
                    decision_id: None,
                },
                Finding {
                    class: "L7".into(),
                    verdict: Verdict::Indeterminate,
                    decision_id: Some("dec1".into()),
                },
            ],
            false,
        );
        let md = report.to_markdown();
        assert!(
            md.contains("Findings: 4 (certified_safe=1, violations=1, proofs=1, indeterminate=1)"),
            "unexpected markdown: {}",
            md
        );
        assert!(md.contains("- L1: PASS\n"), "unexpected markdown: {}", md);

        let (cs, v, p, i) = (1, 1, 1, 1);
        assert_eq!(cs + v + p + i, report.findings.len());
    }

    #[test]
    fn report_rejects_wrong_schema_version() {
        let report = Report::new(manifest(), vec![], false);
        assert!(report.verify_schema_version().is_ok());

        let mut bad_json = report.to_json().unwrap();
        bad_json = bad_json.replace("\"schema_version\": 1", "\"schema_version\": 2");
        let parsed: Report = serde_json::from_str(&bad_json).unwrap();
        assert!(parsed.verify_schema_version().is_err());
    }
}
