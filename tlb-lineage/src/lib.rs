use std::cmp::Ordering;
use std::collections::HashMap;
use tlb_core::{Finding, Interval, Stamp, Ext};

#[derive(Clone, Debug)]
pub struct Lineage;

impl Lineage {
    pub fn new() -> Self { Self }

    pub fn compute_intervals(manifest: &tlb_manifest::PipelineManifest) -> HashMap<String, Interval> {
        let mut map: HashMap<String, Interval> = HashMap::new();

        // Sources
        for source in &manifest.sources {
            let av = &source.availability;
            let lo = match av.earliest {
                Some(s) => Ext::Finite(s.clone()),
                None => Ext::NegInf,
            };
            let hi = match av.latest {
                Some(s) => Ext::Finite(s.clone()),
                None => Ext::PosInf,
            };
            map.insert(source.id.clone(), Interval::closed(lo, hi));
        }

        // Operators: merge inputs
        for op in &manifest.operators {
            let mut cur_lo = Ext::PosInf;
            let mut cur_hi = Ext::NegInf;
            let mut unknown = false;

            for input in &op.inputs {
                if let Some(interval) = map.get(input) {
                    match interval {
                        Interval::Unknown => {
                            unknown = true;
                            break;
                        }
                        Interval::Never | Interval::Always => {
                            continue;
                        }
                        Interval::Closed { lo, hi } => {
                            if lo.cmp(&cur_lo) == Ordering::Less {
                                cur_lo = lo.clone();
                            }
                            if hi.cmp(&cur_hi) == Ordering::Greater {
                                cur_hi = hi.clone();
                            }
                        }
                    }
                }
            }

            if unknown {
                map.insert(op.id.clone(), Interval::Unknown);
            } else if cur_lo.cmp(&cur_hi) != Ordering::Less {
                map.insert(op.id.clone(), Interval::Unknown);
            } else {
                map.insert(op.id.clone(), Interval::Closed { lo: cur_lo, hi: cur_hi });
            }
        }

        // Models: available from fit_completion onward
        for model in &manifest.models {
            let lo = Ext::Finite(model.fit_completion.clone());
            let hi = Ext::PosInf;
            map.insert(model.id.clone(), Interval::Closed { lo, hi });
        }

        // Decisions: available at their time onward
        for decision in &manifest.decisions {
            let lo = Ext::Finite(decision.time.clone());
            let hi = Ext::PosInf;
            map.insert(decision.id.clone(), Interval::Closed { lo, hi });
        }

        map
    }

    pub fn detect_l1(manifest: &tlb_manifest::PipelineManifest) -> Vec<Finding> {
        let intervals = Self::compute_intervals(manifest);
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0 as i128;
            for feature in &decision.features {
                if let Some(interval) = intervals.get(feature) {
                    if let Interval::Closed { lo, hi: _ } = interval {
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

    pub fn detect_l2(manifest: &tlb_manifest::PipelineManifest) -> Vec<Finding> {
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

    pub fn detect_l6(manifest: &tlb_manifest::PipelineManifest) -> Vec<Finding> {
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

    pub fn run_checks(manifest: &tlb_manifest::PipelineManifest) -> Vec<Finding> {
        let mut results = Vec::new();
        results.extend(Self::detect_l1(manifest));
        results.extend(Self::detect_l2(manifest));
        results.extend(Self::detect_l6(manifest));
        results
    }
}