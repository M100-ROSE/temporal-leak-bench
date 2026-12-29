use tlb_core::Verdict;
use tlb_detect::StructuralDetector;
use tlb_manifest::PipelineManifest;

#[derive(Clone, Debug)]
pub struct Assurance {
    pub coverage_percent: f64,
    pub verified: bool,
}

impl Assurance {
    pub fn new() -> Self {
        Self {
            coverage_percent: 0.0,
            verified: false,
        }
    }

    pub fn compute_coverage(manifest: &PipelineManifest) -> f64 {
        let findings = StructuralDetector::run_checks(manifest, None);

        if manifest.decisions.is_empty() {
            return 0.0;
        }

        let total = manifest.decisions.len();
        let covered = manifest
            .decisions
            .iter()
            .filter(|decision| {
                findings
                    .iter()
                    .any(|f| f.decision_id.as_deref() == Some(decision.id.as_str()))
            })
            .count();

        (covered as f64 / total as f64) * 100.0
    }

    pub fn certify(manifest: &PipelineManifest) -> Result<String, String> {
        if manifest.decisions.is_empty() {
            return Err("FAIL (no decisions)".to_string());
        }

        let findings = StructuralDetector::run_checks(manifest, None);

        if findings
            .iter()
            .any(|f| f.verdict == Verdict::Violation || f.verdict == Verdict::StructuralProof)
        {
            return Err("FAIL (violations found)".to_string());
        }

        if findings.iter().any(|f| f.verdict == Verdict::Indeterminate) {
            return Err("FAIL (indeterminate: not verified)".to_string());
        }

        Ok("PASS".to_string())
    }
}

impl Default for Assurance {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_manifest::{CmpPolicy, Preset, TaskProfile};

    #[test]
    fn bug6_manifest_without_decisions_must_not_pass() {
        let manifest = tlb_manifest::PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: CmpPolicy::Strict,
            },
            sources: vec![],
            operators: vec![],
            models: vec![],
            decisions: vec![],
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        };
        let result = Assurance::certify(&manifest);
        assert!(
            result.is_err(),
            "bug6: manifesto sem decisões não pode dar PASS"
        );
    }
}
