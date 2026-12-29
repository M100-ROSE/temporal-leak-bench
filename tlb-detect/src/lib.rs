use tlb_core::{Finding, Interval, Ext};
use tlb_lineage::Lineage;
use tlb_manifest::{PipelineManifest, SourceRole};
use std::collections::HashSet;

pub struct StructuralDetector;

impl StructuralDetector {
    pub fn new() -> Self { Self }

    /// L1: feature availability (`latest`, capped by `feature_cutoff`) must not
    /// exceed the decision instant under the configured comparison policy.
    /// Missing or unknown data is not verified (never PASS).
    pub fn detect_l1(manifest: &PipelineManifest) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0 as i128;
            let cutoff = decision.feature_cutoff.map(|c| c.0);

            for feature in &decision.features {
                let mut leak = false;

                match intervals.get(feature) {
                    Some(Interval::Closed { lo: _, hi }) => match *hi {
                        Ext::Finite(t) => {
                            let latest = t.0;
                            match manifest.task.comparison {
                                tlb_manifest::CmpPolicy::Strict => {
                                    if latest >= decision_time {
                                        leak = true;
                                    }
                                }
                                tlb_manifest::CmpPolicy::Weak => {
                                    if latest > decision_time {
                                        leak = true;
                                    }
                                }
                            }
                            if let Some(cutoff_val) = cutoff {
                                if latest > cutoff_val {
                                    leak = true;
                                }
                            }
                        }
                        Ext::PosInf | Ext::NegInf => leak = true,
                    },
                    Some(_) | None => leak = true,
                }

                if leak {
                    findings.push(Finding {
                        class: "L1".to_string(),
                        verdict: "Breached".to_string(),
                        decision_id: Some(decision.id.clone()),
                    });
                    break;
                }
            }
        }

        findings
    }

    /// L2: model fit_completion must not be after the decision instant, and
    /// deployed must exist and not be after the decision instant.
    pub fn detect_l2(manifest: &PipelineManifest) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0 as i128;

            if let Some(model_id) = &decision.model {
                if let Some(model) = manifest.models.iter().find(|m| m.id == *model_id) {
                    // Check that model's inputs' latest <= decision_time
                    // (inputs may be operators, use computed intervals)
                    for input in &model.inputs {
                        if let Some(interval) = intervals.get(input) {
                            if let Interval::Closed { lo: _, hi } = interval {
                                if let Ext::Finite(t) = *hi {
                                    let val = t.0;
                                    if val > decision_time {
                                        findings.push(Finding {
                                            class: "L2".to_string(),
                                            verdict: "Breached".to_string(),
                                            decision_id: Some(decision.id.clone()),
                                        });
                                    }
                                }
                            }
                        }
                    }

                    // fit_completion cannot be after decision time
                    // strict: fit_completion >= decision_time -> leak
                    // weak: fit_completion > decision_time -> leak
                    if model.fit_completion.0 >= decision_time {
                        findings.push(Finding {
                            class: "L2".to_string(),
                            verdict: "Breached".to_string(),
                            decision_id: Some(decision.id.clone()),
                        });
                    }

                    // deployed must exist and not be after decision
                    match model.deployed {
                        Some(d) if d.0 > decision_time => {
                            findings.push(Finding {
                                class: "L2".to_string(),
                                verdict: "Breached".to_string(),
                                decision_id: Some(decision.id.clone()),
                            });
                        }
                        Some(d) if d.0 < model.fit_completion.0 => {
                            findings.push(Finding {
                                class: "L2".to_string(),
                                verdict: "Breached".to_string(),
                                decision_id: Some(decision.id.clone()),
                            });
                        }
                        None => {
                            findings.push(Finding {
                                class: "L2".to_string(),
                                verdict: "Breached".to_string(),
                                decision_id: Some(decision.id.clone()),
                            });
                        }
                        _ => {}
                    }
                }
            }
        }

        findings
    }

    /// Returns all ids that carry the label mark, either declared directly on a
/// source via `role: "label"` or propagated transitively through operators.
fn label_ids(manifest: &PipelineManifest) -> HashSet<&str> {
    let mut labels: HashSet<&str> = manifest
        .sources
        .iter()
        .filter(|s| s.role == Some(SourceRole::Label))
        .map(|s| s.id.as_str())
        .collect();

    loop {
        let mut changed = false;
        for op in &manifest.operators {
            if labels.contains(op.id.as_str()) {
                continue;
            }
            if op.inputs.iter().any(|i| labels.contains(i.as_str())) {
                labels.insert(op.id.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    labels
}

/// L6: label must be declared via source field (`role: "label"`) and cannot be used as a feature,
/// even transitively through operators.
pub fn detect_l6(manifest: &PipelineManifest) -> Vec<Finding> {
    let labeled = Self::label_ids(manifest);
    let mut findings = Vec::new();

    for decision in &manifest.decisions {
        if decision.features.iter().any(|f| labeled.contains(f.as_str())) {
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
fn build_manifest(
    sources: Vec<(&str, Option<i128>, Option<i128>)>,
    operators: Vec<tlb_manifest::OperatorDecl>,
    models: Vec<tlb_manifest::ModelDecl>,
    decisions: Vec<tlb_manifest::DecisionDecl>,
    comparison: tlb_manifest::CmpPolicy,
) -> tlb_manifest::PipelineManifest {
    tlb_manifest::PipelineManifest {
        schema_version: 1,
        task: tlb_manifest::TaskProfile { preset: tlb_manifest::Preset::HistoricalReplay, comparison },
        sources: sources.into_iter().map(|(id, earliest, latest)| tlb_manifest::SourceDecl {
            id: id.to_string(),
            role: None,
            availability: tlb_manifest::Availability { earliest: earliest.map(tlb_core::Stamp::new), latest: latest.map(tlb_core::Stamp::new) },
        }).collect(),
        operators,
        models,
        decisions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str;
    use tlb_core::Stamp;
    use tlb_manifest::{CmpPolicy, DecisionDecl, OperatorKind, OperatorDecl};

    #[test]
    fn detect_l1_reports_future_source() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(1000))],
            vec![],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["src1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L1"), "caso 2: source [0,1000] deve vazar");
    }

    #[test]
    fn op_combining_past_and_future_source_leaks() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50)), ("b", Some(200), Some(300))],
            vec![OperatorDecl { id: "op1".into(), kind: OperatorKind::Derive, inputs: vec!["a".into(), "b".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None }],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["op1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L1"), "caso 1: op combina [0,50] com [200,300] deve vazar");
    }

    #[test]
    fn op_over_point_source_future_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(200))],
            vec![OperatorDecl { id: "op1".into(), kind: OperatorKind::Derive, inputs: vec!["src1".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None }],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["op1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L1"), "caso 3: fonte pontual [200,200] deve vazar");
    }

    #[test]
    fn out_of_order_operators_with_future_source_leak() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![
                OperatorDecl { id: "op1".into(), kind: OperatorKind::Derive, inputs: vec!["op0".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None },
                OperatorDecl { id: "op0".into(), kind: OperatorKind::Derive, inputs: vec!["src1".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None },
            ],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["op1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L1" && f.decision_id.as_deref() == Some("dec1")), "caso 4: operadores fora de ordem com fonte futura deve vazar");
    }

    #[test]
    fn nonexistent_feature_fails() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["nonexistent".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.decision_id.as_deref() == Some("dec1")), "caso 5: feature que não existe deve reprovar a decisão");
    }

    #[test]
    fn model_fit_before_latest_of_inputs_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![],
            vec![tlb_manifest::ModelDecl { id: "m1".into(), inputs: vec!["src1".into()], fit_completion: Stamp::new(50), deployed: None }],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec![], model: Some("m1".into()) }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L2"), "caso 6: fit_completion=50 < latest das entradas=300 deve vazar");
    }

    #[test]
    fn label_used_as_feature_with_other_name_leaks() {
        let json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [ { "id": "target", "role": "label", "availability": { "earliest": 0, "latest": 50 } } ],
            "operators": [],
            "models": [],
            "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["target"] } ]
        }"#;
        let manifest: PipelineManifest = from_str(json).unwrap();
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L6"), "caso 7: rótulo usado como feature com outro nome deve vazar (L6)");
    }

    // --- Controles que devem passar ---

    #[test]
    fn direct_past_source_passes() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["src1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.is_empty(), "controle: fonte [0,50] usada direto não deve vazar");
    }

    #[test]
    fn zscore_over_two_passed_sources_passes() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50)), ("b", Some(0), Some(80))],
            vec![OperatorDecl { id: "op1".into(), kind: OperatorKind::Derive, inputs: vec!["a".into(), "b".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None }],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["op1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.is_empty(), "controle: z-score sobre duas fontes passadas não deve vazar");
    }

    #[test]
    fn model_fit_completion_checks_inputs_via_operators() {
        // Modelo fit_completion=50, fonte [200,300] -> deve vazar (L2)
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![
                OperatorDecl { id: "op1".into(), kind: OperatorKind::Derive, inputs: vec!["src1".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None },
            ],
            vec![tlb_manifest::ModelDecl { id: "model1".into(), inputs: vec!["src1".into()], fit_completion: Stamp::new(50), deployed: None }],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: None, features: vec![], model: Some("model1".into()) }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L2"), "caso 2: modelo fit_completion=50 sobre fonte [200,300] deve vazar");
    }

    #[test]
    fn bug4_fit_completion_equal_decision_time() {
        // Decisão em t=100, strict; modelo fit_completion=100, deployed=150
        // fit_completion == decision_time -> deve vazar (L2) em strict
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl { id: "model1".into(), inputs: vec![], fit_completion: Stamp::new(100), deployed: Some(Stamp::new(150)) }],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: None, features: vec![], model: Some("model1".into()) }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L2" && f.verdict == "Breached"),
                "bug4: fit_completion=100 com decisão em t=100 deve vazar (L2 Breached)");
    }

    #[test]
    fn bug3_deployed_before_fit_completion() {
        // Decisão em t=100, strict; modelo com deployed=50, fit_completion=100
        // deployed < fit_completion -> deve vazar (L2)
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl { id: "model1".into(), inputs: vec![], fit_completion: Stamp::new(100), deployed: Some(Stamp::new(50)) }],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: None, features: vec![], model: Some("model1".into()) }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L2" && f.verdict == "Breached"),
                "bug3: deployed=50 < fit_completion=100 deve vazar (L2 Breached)");
    }

    #[test]
    fn bug7_derived_from_point_source_passes() {
        // Decisão em t=100, strict; fonte pontual [10,10], operador Derive
        // latest=10 < decision_time=100 e < cutoff -> deve passar (sem findings)
        let manifest = build_manifest(
            vec![("src1", Some(10), Some(10))],
            vec![OperatorDecl { id: "op1".into(), kind: OperatorKind::Derive, inputs: vec!["src1".into()], max_delay_seconds: 0, closed_at: None, lateness: None, branches: None }],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec!["op1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.is_empty(), "bug7: valor derivado de fonte pontual [10,10] deve passar");
    }

    #[test]
    fn model_trained_and_deployed_before_decision_passes() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![tlb_manifest::ModelDecl { id: "m1".into(), inputs: vec!["src1".into()], fit_completion: Stamp::new(40), deployed: Some(Stamp::new(60)) }],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(100)), features: vec![], model: Some("m1".into()) }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.is_empty(), "controle: modelo treinado e implantado antes da decisão não deve vazar");
    }

    #[test]
    fn bug1_cutoff_must_not_reduce_latest() {
        // Decisão em t=100, strict, cutoff=50
        // Fonte [0,80] tem latest=80 > cutoff=50, então deve vazar (L1)
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(80))],
            vec![],
            vec![],
            vec![DecisionDecl { id: "dec1".into(), time: Stamp::new(100), feature_cutoff: Some(Stamp::new(50)), features: vec!["src1".into()], model: None }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest);
        assert!(findings.iter().any(|f| f.class == "L1" && f.verdict == "Breached"),
                "bug1: fonte [0,80] com cutoff=50 deve vazar (L1 Breached)");
    }
}