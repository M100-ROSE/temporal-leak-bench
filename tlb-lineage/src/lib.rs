use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use tlb_core::{Interval, Ext};
use tlb_manifest::OperatorKind;

#[derive(Clone, Debug)]
pub struct Lineage;

impl Lineage {
    pub fn new() -> Self { Self }

    /// Computes interval for each id involved.
    ///
    /// - Sources: earliest/latest availability.
    /// - Operators: only Derive kind propagates intervals by taking max of inputs.
    ///   Other kinds (Window, Conditional, Fit, Opaque) are treated as Unknown.
    /// - Models: available from fit_completion onward.
    /// - Decisions: available at their time onward.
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

        // Operators: iterate twice to propagate intervals forward regardless of declaration order.
        // Only Derive kind contributes an interval.
        for _ in 0..2 {
            for op in &manifest.operators {
                // Skip non-Derive operators – they have no defined interval.
                if op.kind != OperatorKind::Derive {
                    continue;
                }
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
                    } else {
                        unknown = true;
                        break;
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
        }

        // Models: available from fit_completion onward.
        for model in &manifest.models {
            let lo = Ext::Finite(model.fit_completion.clone());
            let hi = Ext::PosInf;
            map.insert(model.id.clone(), Interval::closed(lo, hi));
        }

        // Decisions: available at their time onward.
        for decision in &manifest.decisions {
            let lo = Ext::Finite(decision.time.clone());
            let hi = Ext::PosInf;
            map.insert(decision.id.clone(), Interval::closed(lo, hi));
        }

        map
    }

    /// Detects cycles among operators based on dependencies (input references).
    pub fn has_cycle(operators: &[tlb_manifest::OperatorDecl]) -> bool {
        use std::collections::VecDeque;

        let op_ids: HashSet<&str> = operators.iter().map(|o| o.id.as_str()).collect();
        let mut indegree: HashMap<&str, usize> =
            operators.iter().map(|o| (o.id.as_str(), 0)).collect();
        let mut adjacency: HashMap<&str, Vec<&str>> = HashMap::new();

        for op in operators {
            for input in &op.inputs {
                if op_ids.contains(input.as_str()) {
                    // Dependency: input must precede op.
                    adjacency.entry(input.as_str()).or_default().push(op.id.as_str());
                    *indegree.entry(op.id.as_str()).or_insert(0) += 1;
                }
            }
        }

        let mut queue: VecDeque<&str> = indegree
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(id, _)| *id)
            .collect();

        let mut processed = 0;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            if let Some(consumers) = adjacency.get(node) {
                for consumer in consumers {
                    if let Some(d) = indegree.get_mut(*consumer) {
                        *d -= 1;
                        if *d == 0 {
                            queue.push_back(*consumer);
                        }
                    }
                }
            }
        }

        processed != op_ids.len()
    }

    /// Validates manifest structure:
    /// - No duplicate ids across sources, operators, models, decisions.
    /// - All operator inputs and model inputs refer to existing ids.
    /// - No operator cycle.
    pub fn validate(manifest: &tlb_manifest::PipelineManifest) -> Result<(), String> {
        let mut ids: HashSet<&str> = HashSet::new();

        for source in &manifest.sources {
            if !ids.insert(source.id.as_str()) {
                return Err(format!("duplicate source id: {}", source.id));
            }
        }
        for op in &manifest.operators {
            if !ids.insert(op.id.as_str()) {
                return Err(format!("duplicate operator id: {}", op.id));
            }
        }
        for model in &manifest.models {
            if !ids.insert(model.id.as_str()) {
                return Err(format!("duplicate model id: {}", model.id));
            }
        }
        for decision in &manifest.decisions {
            if !ids.insert(decision.id.as_str()) {
                return Err(format!("duplicate decision id: {}", decision.id));
            }
        }

        for op in &manifest.operators {
            for input in &op.inputs {
                if !ids.contains(input.as_str()) {
                    return Err(format!("unknown reference in operator {} input: {}", op.id, input));
                }
            }
        }

        for model in &manifest.models {
            for input in &model.inputs {
                if !ids.contains(input.as_str()) {
                    return Err(format!("unknown reference in model {} input: {}", model.id, input));
                }
            }
        }

        // Cycle detection among operators
        if Self::has_cycle(&manifest.operators) {
            return Err("operator dependency cycle detected".to_string());
        }

        Ok(())
    }
}
