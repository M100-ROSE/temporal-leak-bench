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
