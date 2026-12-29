use tlb_core::{Finding, Interval};
use tlb_lineage::Lineage;
use tlb_manifest::PipelineManifest;

pub struct StructuralDetector;

impl StructuralDetector {
    pub fn new() -> Self { Self }

    pub fn detect_l1(manifest: &PipelineManifest) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0 as i128;
            for feature in &decision.features {
                if let Some(interval) = intervals.get(feature) {
                    if let Interval::Closed { lo, hi: _ } = interval {
                        if let tlb_core::Ext::Finite(t) = lo {
                            if t.0 as i128 > decision_time {
                                findings.push(Finding {
                                    class: "L1".to_string(),
                                    verdict: "Future data used".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        findings
    }

    pub fn detect_l2(manifest: &PipelineManifest) -> Vec<Finding> {
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            if let Some(model_id) = &decision.model {
                if let Some(model) = manifest.models.iter().find(|m| m.id == *model_id) {
                    if model.fit_completion.0 as i128 > decision.time.0 as i128 {
                        findings.push(Finding {
                            class: "L2".to_string(),
                            verdict: "Model fitted after decision".to_string(),
                        });
                    }
                }
            }
        }

        findings
    }

    pub fn detect_l6(manifest: &PipelineManifest) -> Vec<Finding> {
        let mut findings = Vec::new();
        for decision in &manifest.decisions {
            if decision.features.iter().any(|f| f == "label") {
                findings.push(Finding {
                    class: "L6".to_string(),
                    verdict: "Label leakage detected".to_string(),
                });
            }
        }
        findings
    }

    pub fn run_checks(manifest: &PipelineManifest) -> Vec<Finding> {
        let mut results = Vec::new();
        results.extend(Self::detect_l1(manifest));
        results.extend(Self::detect_l2(manifest));
        results.extend(Self::detect_l6(manifest));
        results
    }
}