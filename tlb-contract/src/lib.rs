use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tlb_manifest::PipelineManifest;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantsResult {
    pub invariants: Vec<String>,
    pub violations: Vec<String>,
}

impl InvariantsResult {
    pub fn new() -> Self {
        Self {
            invariants: Vec::new(),
            violations: Vec::new(),
        }
    }
}

impl Default for InvariantsResult {
    fn default() -> Self {
        Self::new()
    }
}

pub fn check_invariants(manifest: &PipelineManifest) -> InvariantsResult {
    let mut result = InvariantsResult::new();

    // I1: A source without availability cannot be used in a decision.
    for source in &manifest.sources {
        if source.availability.earliest.is_none() && source.availability.latest.is_none() {
            for decision in &manifest.decisions {
                for feature in &decision.features {
                    if feature == &source.id {
                        result.violations.push(format!(
                            "I1: Source '{}' has no availability but is used in decision '{}'",
                            source.id, decision.id
                        ));
                    }
                }
            }
        }
    }

    // I2: A model must be fit before any decision that references it.
    for decision in &manifest.decisions {
        if let Some(model_id) = &decision.model {
            if let Some(model) = manifest.models.iter().find(|m| m.id == *model_id) {
                if model.fit_completion.0 > decision.time.0 {
                    result.violations.push(format!(
                        "I2: Model '{}' fitted at {} after decision '{}' at {}",
                        model.id, model.fit_completion.0, decision.id, decision.time.0
                    ));
                }
            }
        }
    }

    // I3: A decision must have a model if its features include a model id.
    for decision in &manifest.decisions {
        if decision.model.is_none() {
            for feature in &decision.features {
                if manifest.models.iter().any(|m| m.id == *feature) {
                    result.violations.push(format!(
                        "I3: Decision '{}' references model '{}' in features but has no model",
                        decision.id, feature
                    ));
                }
            }
        }
    }

    // I4: feature_cutoff must be <= decision time.
    for decision in &manifest.decisions {
        if let Some(cutoff) = &decision.feature_cutoff {
            if cutoff.0 > decision.time.0 {
                result.violations.push(format!(
                    "I4: feature_cutoff {} for decision '{}' is after decision time {}",
                    cutoff.0, decision.id, decision.time.0
                ));
            }
        }
    }

    // I5: referenced model must be deployed.
    for decision in &manifest.decisions {
        if let Some(model_id) = &decision.model {
            if let Some(model) = manifest.models.iter().find(|m| m.id == *model_id) {
                if model.deployed.is_none() {
                    result.violations.push(format!(
                        "I5: model '{}' referenced in decision '{}' is not deployed",
                        model.id, decision.id
                    ));
                }
            }
        }
    }

    // I6: all features used in decisions must exist as source, operator, or model id.
    let mut all_ids: HashSet<&str> = HashSet::new();
    for s in &manifest.sources {
        all_ids.insert(s.id.as_str());
    }
    for o in &manifest.operators {
        all_ids.insert(o.id.as_str());
    }
    for m in &manifest.models {
        all_ids.insert(m.id.as_str());
    }

    for decision in &manifest.decisions {
        for feature in &decision.features {
            if !all_ids.contains(feature.as_str()) {
                result.violations.push(format!(
                    "I6: feature '{}' used in decision '{}' does not correspond to any source, operator, or model",
                    feature, decision.id
                ));
            }
        }
    }

    result.invariants = vec![
        "I1: Never-available source cannot be used in decision".to_string(),
        "I2: Model must be fitted before decision".to_string(),
        "I3: Decision with model reference must have model defined".to_string(),
        "I4: feature_cutoff must be <= decision time".to_string(),
        "I5: referenced model must be deployed".to_string(),
        "I6: all decision features must correspond to existing source".to_string(),
    ];

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Stamp;
    use tlb_manifest::{
        Availability, CmpPolicy, DecisionDecl, ModelDecl, OperatorDecl, OperatorKind, Preset,
        SourceDecl, TaskProfile,
    };

    fn manifest(
        sources: Vec<SourceDecl>,
        operators: Vec<OperatorDecl>,
        models: Vec<ModelDecl>,
        decisions: Vec<DecisionDecl>,
    ) -> PipelineManifest {
        PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: CmpPolicy::Strict,
            },
            sources,
            operators,
            models,
            decisions,
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        }
    }

    fn source(id: &str, earliest: Option<i128>, latest: Option<i128>) -> SourceDecl {
        SourceDecl {
            id: id.into(),
            role: None,
            value: None,
            availability: Availability {
                earliest: earliest.map(Stamp::new),
                latest: latest.map(Stamp::new),
            },
        }
    }

    fn decision(
        id: &str,
        time: i128,
        cutoff: Option<i128>,
        features: &[&str],
        model: Option<&str>,
    ) -> DecisionDecl {
        DecisionDecl {
            id: id.into(),
            time: Stamp::new(time),
            feature_cutoff: cutoff.map(Stamp::new),
            features: features.iter().map(|s| s.to_string()).collect(),
            model: model.map(|s| s.to_string()),
        }
    }

    #[test]
    fn empty_manifest_lists_invariants_and_has_no_violations() {
        let m = manifest(vec![], vec![], vec![], vec![]);
        let result = check_invariants(&m);
        assert_eq!(result.invariants.len(), 6);
        assert!(result.violations.is_empty());
    }

    #[test]
    fn new_and_default_are_empty() {
        let a = InvariantsResult::new();
        assert!(a.invariants.is_empty());
        assert!(a.violations.is_empty());
        let b = InvariantsResult::default();
        assert!(b.invariants.is_empty());
        assert!(b.violations.is_empty());
    }

    #[test]
    fn clean_manifest_has_no_violations() {
        let m = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["src1".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["op1".into()],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![decision("dec1", 100, Some(100), &["op1"], Some("m1"))],
        );
        let result = check_invariants(&m);
        assert!(
            result.violations.is_empty(),
            "expected no violations, got {:?}",
            result.violations
        );
    }

    #[test]
    fn i1_source_without_availability_used_in_feature() {
        let m = manifest(
            vec![source("dead", None, None)],
            vec![],
            vec![],
            vec![decision("dec1", 100, Some(100), &["dead"], None)],
        );
        let result = check_invariants(&m);
        assert!(result.violations.iter().any(|v| v.starts_with("I1:")));
    }

    #[test]
    fn i2_model_fitted_after_decision() {
        let m = manifest(
            vec![],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(150),
                deployed: Some(Stamp::new(160)),
            }],
            vec![decision("dec1", 100, Some(100), &[], Some("m1"))],
        );
        let result = check_invariants(&m);
        assert!(result.violations.iter().any(|v| v.starts_with("I2:")));
    }

    #[test]
    fn i3_model_used_as_feature_without_model_ref() {
        let m = manifest(
            vec![],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(10),
                deployed: Some(Stamp::new(20)),
            }],
            vec![decision("dec1", 100, Some(100), &["m1"], None)],
        );
        let result = check_invariants(&m);
        assert!(result.violations.iter().any(|v| v.starts_with("I3:")));
    }

    #[test]
    fn i4_feature_cutoff_after_decision_time() {
        let m = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![decision("dec1", 100, Some(150), &["src1"], None)],
        );
        let result = check_invariants(&m);
        assert!(result.violations.iter().any(|v| v.starts_with("I4:")));
    }

    #[test]
    fn i5_model_referenced_without_deployment() {
        let m = manifest(
            vec![],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(10),
                deployed: None,
            }],
            vec![decision("dec1", 100, Some(100), &[], Some("m1"))],
        );
        let result = check_invariants(&m);
        assert!(result.violations.iter().any(|v| v.starts_with("I5:")));
    }

    #[test]
    fn i6_feature_not_corresponding_to_any_id() {
        let m = manifest(
            vec![],
            vec![],
            vec![],
            vec![decision("dec1", 100, Some(100), &["ghost"], None)],
        );
        let result = check_invariants(&m);
        assert!(result.violations.iter().any(|v| v.starts_with("I6:")));
    }

    #[test]
    fn invariants_result_serde_roundtrip() {
        let result = check_invariants(&manifest(
            vec![source("dead", None, None)],
            vec![],
            vec![],
            vec![decision("dec1", 100, Some(100), &["dead"], None)],
        ));
        let json = serde_json::to_string(&result).unwrap();
        let back: InvariantsResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back.invariants.len(), 6);
        assert_eq!(back.violations.len(), result.violations.len());
        assert!(serde_json::from_str::<InvariantsResult>(
            r#"{"invariants":[],"violations":[],"x":1}"#
        )
        .is_err());
    }
}
