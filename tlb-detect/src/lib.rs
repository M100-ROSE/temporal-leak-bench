use tlb_core::{Finding, Interval, Ext};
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
                    if let Interval::Closed { lo, .. } = interval {
                        if let Ext::Finite(t) = lo {
                            if t.0 as i128 > decision_time {
                                findings.push(Finding {
                                    class: "L1".to_string(),
                                    verdict: "Breached".to_string(),
                                    decision_id: Some(decision.id.clone()),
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
                    if model.fit_completion.0 > decision.time.0 {
                        findings.push(Finding {
                            class: "L2".to_string(),
                            verdict: "Breached".to_string(),
                            decision_id: Some(decision.id.clone()),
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
                    verdict: "Breached".to_string(),
                    decision_id: Some(decision.id.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Stamp;
    use tlb_manifest::{Availability, CmpPolicy, DecisionDecl, Preset, SourceDecl, TaskProfile};

    #[test]
    fn detect_l1_reports_future_source() {
        let manifest = PipelineManifest {
            schema_version: 1,
            task: TaskProfile { preset: Preset::HistoricalReplay, comparison: CmpPolicy::Strict },
            sources: vec![SourceDecl {
                id: "src1".to_string(),
                availability: Availability { earliest: Some(Stamp::new(200)), latest: Some(Stamp::new(1000)) },
            }],
            operators: vec![],
            models: vec![],
            decisions: vec![DecisionDecl {
                id: "dec1".to_string(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["src1".to_string()],
                model: None,
            }],
        };
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L1"));
    }
}