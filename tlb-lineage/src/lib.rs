use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tlb_core::{Ext, Interval};
use tlb_manifest::OperatorKind;

#[derive(Clone, Debug)]
pub struct Lineage;

impl Lineage {
    pub fn new() -> Self {
        Self
    }

    /// Computes interval for each id involved.
    ///
    /// - Sources: earliest/latest availability.
    /// - Operators: only Derive kind propagates intervals by taking max of inputs.
    ///   Other kinds (Window, Conditional, Fit, Opaque) are treated as Unknown.
    /// - Models: available from fit_completion onward.
    /// - Decisions: available at their time onward.
    pub fn compute_intervals(
        manifest: &tlb_manifest::PipelineManifest,
    ) -> HashMap<String, Interval> {
        let mut map: HashMap<String, Interval> = HashMap::new();

        // Sources
        for source in &manifest.sources {
            let av = &source.availability;
            let lo = match av.earliest {
                Some(s) => Ext::Finite(s),
                None => Ext::NegInf,
            };
            let hi = match av.latest {
                Some(s) => Ext::Finite(s),
                None => Ext::PosInf,
            };
            map.insert(source.id.clone(), Interval::closed(lo, hi));
        }

        // Operators: process in topological order so intervals propagate correctly
        // regardless of declaration order. Only Derive kind contributes an interval;
        // Fit with a non-empty scope exposes a synthetic `<fit_id>::param` interval,
        // and Transform resolves only when it consumes such a parameter (directly or
        // transitively through other transforms).
        {
            let ordered = Lineage::topological_order(&manifest.operators);
            let mut fit_params: HashSet<String> = HashSet::new();
            let mut transform_dependents: HashSet<String> = HashSet::new();

            let hull_of = |inputs: &[String],
                           map: &HashMap<String, Interval>,
                           fit_params: &HashSet<String>,
                           use_fit_param: bool|
             -> Interval {
                let mut cur_lo = Ext::PosInf;
                let mut cur_hi = Ext::NegInf;
                for input in inputs {
                    let interval = if use_fit_param && fit_params.contains(input) {
                        map.get(&format!("{}::param", input))
                    } else {
                        map.get(input)
                    };
                    let Some(interval) = interval else {
                        return Interval::Unknown;
                    };
                    match interval {
                        Interval::Unknown => return Interval::Unknown,
                        Interval::Never | Interval::Always => continue,
                        Interval::Closed { lo, hi } => {
                            if lo.cmp(&cur_lo) == Ordering::Less {
                                cur_lo = *lo;
                            }
                            if hi.cmp(&cur_hi) == Ordering::Greater {
                                cur_hi = *hi;
                            }
                        }
                    }
                }
                if cur_lo.cmp(&cur_hi) == Ordering::Greater {
                    Interval::Unknown
                } else {
                    Interval::Closed {
                        lo: cur_lo,
                        hi: cur_hi,
                    }
                }
            };

            for op in ordered {
                match op.kind {
                    OperatorKind::Derive => {
                        let interval = hull_of(&op.inputs, &map, &fit_params, false);
                        map.insert(op.id.clone(), interval);
                    }
                    OperatorKind::Fit => {
                        if op.inputs.is_empty() {
                            continue;
                        }
                        let mut interval = hull_of(&op.inputs, &map, &fit_params, false);
                        if let (Some(closed_at), Interval::Closed { lo, hi }) =
                            (op.closed_at, interval)
                        {
                            let closed = Ext::Finite(closed_at);
                            let hi = if hi.cmp(&closed) == Ordering::Less {
                                closed
                            } else {
                                hi
                            };
                            interval = Interval::Closed { lo, hi };
                        }
                        fit_params.insert(op.id.clone());
                        map.insert(format!("{}::param", op.id), interval);
                    }
                    OperatorKind::Transform => {
                        let uses_fit = op.inputs.iter().any(|input| {
                            fit_params.contains(input) || transform_dependents.contains(input)
                        });
                        if !uses_fit {
                            continue;
                        }
                        transform_dependents.insert(op.id.clone());
                        let interval = hull_of(&op.inputs, &map, &fit_params, true);
                        map.insert(op.id.clone(), interval);
                    }
                    _ => {}
                }
            }
        }

        // Models: available from fit_completion onward.
        for model in &manifest.models {
            let lo = Ext::Finite(model.fit_completion);
            let hi = Ext::PosInf;
            map.insert(model.id.clone(), Interval::closed(lo, hi));
        }

        // Decisions: available at their time onward.
        for decision in &manifest.decisions {
            let lo = Ext::Finite(decision.time);
            let hi = Ext::PosInf;
            map.insert(decision.id.clone(), Interval::closed(lo, hi));
        }

        map
    }

    /// Detects cycles among operators based on dependencies (input references).
    pub fn has_cycle(operators: &[tlb_manifest::OperatorDecl]) -> bool {
        use std::collections::VecDeque;

        // BTree collections keep the traversal canonical and deterministic.
        let op_ids: BTreeSet<&str> = operators.iter().map(|o| o.id.as_str()).collect();
        let mut indegree: BTreeMap<&str, usize> =
            operators.iter().map(|o| (o.id.as_str(), 0)).collect();
        let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

        for op in operators {
            for input in &op.inputs {
                if op_ids.contains(input.as_str()) {
                    // Dependency: input must precede op.
                    let inserted = adjacency
                        .entry(input.as_str())
                        .or_default()
                        .insert(op.id.as_str());
                    if inserted {
                        *indegree.entry(op.id.as_str()).or_insert(0) += 1;
                    }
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
    /// - schema_version must be 1.
    /// - No duplicate ids across sources, operators, models, decisions.
    /// - No duplicate id within `vintages`.
    /// - All operator inputs and model inputs refer to existing ids.
    /// - No operator cycle.
    pub fn validate(manifest: &tlb_manifest::PipelineManifest) -> Result<(), String> {
        if manifest.schema_version != 1 {
            return Err(format!(
                "unsupported schema_version: {}",
                manifest.schema_version
            ));
        }

        // Ids must be non-empty (after trim) for every declared entity.
        if let Some(vintages) = &manifest.vintages {
            for vintage in vintages {
                if vintage.id.trim().is_empty() {
                    return Err("empty vintage id".to_string());
                }
            }
        }
        for source in &manifest.sources {
            if source.id.trim().is_empty() {
                return Err("empty source id".to_string());
            }
        }
        for op in &manifest.operators {
            if op.id.trim().is_empty() {
                return Err("empty operator id".to_string());
            }
        }
        for model in &manifest.models {
            if model.id.trim().is_empty() {
                return Err("empty model id".to_string());
            }
        }
        for decision in &manifest.decisions {
            if decision.id.trim().is_empty() {
                return Err("empty decision id".to_string());
            }
        }

        if let Some(vintages) = &manifest.vintages {
            let mut vintage_ids: HashSet<&str> = HashSet::new();
            for vintage in vintages {
                if !vintage_ids.insert(vintage.id.as_str()) {
                    return Err(format!("duplicate vintage id: {}", vintage.id));
                }
            }
        }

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
                    return Err(format!(
                        "unknown reference in operator {} input: {}",
                        op.id, input
                    ));
                }
            }
        }

        for model in &manifest.models {
            for input in &model.inputs {
                if !ids.contains(input.as_str()) {
                    return Err(format!(
                        "unknown reference in model {} input: {}",
                        model.id, input
                    ));
                }
            }
        }

        // Decision model references must exist
        for decision in &manifest.decisions {
            if let Some(model_id) = &decision.model {
                if !ids.contains(model_id.as_str()) {
                    return Err(format!(
                        "unknown model '{}' referenced in decision '{}'",
                        model_id, decision.id
                    ));
                }
            }
        }

        // Cycle detection among operators
        if Self::has_cycle(&manifest.operators) {
            return Err("operator dependency cycle detected".to_string());
        }

        Ok(())
    }

    /// Returns operators in topological order (dependencies before dependents).
    /// Assumes no cycle (caller should verify with has_cycle).
    ///
    /// The ordering is deterministic: independent operators (no dependency
    /// between them) are returned in lexicographic order of their ids.
    pub fn topological_order(
        operators: &[tlb_manifest::OperatorDecl],
    ) -> Vec<&tlb_manifest::OperatorDecl> {
        use std::collections::VecDeque;

        // BTree collections keep the root queue and consumer iteration
        // canonical (lexicographic by id), independent of HashMap hashing.
        let op_ids: BTreeSet<&str> = operators.iter().map(|o| o.id.as_str()).collect();
        let mut indegree: BTreeMap<&str, usize> =
            operators.iter().map(|o| (o.id.as_str(), 0)).collect();
        let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

        for op in operators {
            for input in &op.inputs {
                if op_ids.contains(input.as_str()) {
                    let inserted = adjacency
                        .entry(input.as_str())
                        .or_default()
                        .insert(op.id.as_str());
                    if inserted {
                        *indegree.entry(op.id.as_str()).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut queue: VecDeque<&str> = indegree
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(id, _)| *id)
            .collect();

        let mut order: Vec<&str> = Vec::new();
        while let Some(node) = queue.pop_front() {
            order.push(node);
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

        // Map back to operator references in the computed canonical order.
        let order_set: BTreeSet<&str> = order.iter().copied().collect();
        let position: HashMap<&str, usize> =
            order.iter().enumerate().map(|(i, &id)| (id, i)).collect();
        let mut result: Vec<&tlb_manifest::OperatorDecl> = operators
            .iter()
            .filter(|o| order_set.contains(o.id.as_str()))
            .collect();
        result.sort_by_key(|o| position.get(o.id.as_str()).copied().unwrap_or(usize::MAX));

        result
    }
}

impl Default for Lineage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Stamp;
    use tlb_manifest::{
        Availability, CmpPolicy, DecisionDecl, ModelDecl, OperatorDecl, OperatorKind, Preset,
        SourceDecl, TaskProfile,
    };

    #[test]
    fn bug5_model_nonexistent_in_decision_must_error() {
        let manifest = tlb_manifest::PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: CmpPolicy::Strict,
            },
            sources: vec![SourceDecl {
                id: "src1".into(),
                role: None,
                value: None,
                availability: Availability {
                    earliest: Some(Stamp::new(0)),
                    latest: Some(Stamp::new(50)),
                },
            }],
            operators: vec![],
            models: vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(40),
                deployed: Some(Stamp::new(60)),
            }],
            decisions: vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["src1".into()],
                model: Some("nonexistent_model".into()),
            }],
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        };
        let result = Lineage::validate(&manifest);
        assert!(
            result.is_err(),
            "bug5: decisão citando modelo inexistente deve dar erro"
        );
    }

    #[test]
    fn bug8_three_operators_reverse_order_must_pass_topological() {
        let manifest = tlb_manifest::PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: CmpPolicy::Strict,
            },
            sources: vec![SourceDecl {
                id: "src1".into(),
                role: None,
                value: None,
                availability: Availability {
                    earliest: Some(Stamp::new(0)),
                    latest: Some(Stamp::new(50)),
                },
            }],
            operators: vec![
                OperatorDecl {
                    id: "op2".into(),
                    kind: OperatorKind::Derive,
                    inputs: vec!["op1".into()],
                    max_delay_seconds: 0,
                    closed_at: None,
                    lateness: None,
                    branches: None,
                },
                OperatorDecl {
                    id: "op1".into(),
                    kind: OperatorKind::Derive,
                    inputs: vec!["op0".into()],
                    max_delay_seconds: 0,
                    closed_at: None,
                    lateness: None,
                    branches: None,
                },
                OperatorDecl {
                    id: "op0".into(),
                    kind: OperatorKind::Derive,
                    inputs: vec!["src1".into()],
                    max_delay_seconds: 0,
                    closed_at: None,
                    lateness: None,
                    branches: None,
                },
            ],
            models: vec![],
            decisions: vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op2".into()],
                model: None,
            }],
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        };
        let intervals = Lineage::compute_intervals(&manifest);
        let i2 = intervals.get("op2");
        assert!(
            i2.is_some(),
            "bug8: cadeia de 3 operadores em ordem inversa deve ter intervalo resolvido"
        );
        if let Some(Interval::Closed {
            hi: Ext::Finite(t), ..
        }) = i2
        {
            assert!(
                t.0 <= 100,
                "bug8: latest da cadeia deve ser <=100, obteve {}",
                t.0
            );
        }
    }

    fn manifest(
        sources: Vec<SourceDecl>,
        operators: Vec<OperatorDecl>,
        models: Vec<ModelDecl>,
        decisions: Vec<DecisionDecl>,
    ) -> tlb_manifest::PipelineManifest {
        tlb_manifest::PipelineManifest {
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

    fn op(id: &str, kind: OperatorKind, inputs: &[&str]) -> OperatorDecl {
        OperatorDecl {
            id: id.into(),
            kind,
            inputs: inputs.iter().map(|s| s.to_string()).collect(),
            max_delay_seconds: 0,
            closed_at: None,
            lateness: None,
            branches: None,
        }
    }

    fn model(id: &str, inputs: &[&str], fit: i128, deployed: Option<i128>) -> ModelDecl {
        ModelDecl {
            id: id.into(),
            inputs: inputs.iter().map(|s| s.to_string()).collect(),
            fit_completion: Stamp::new(fit),
            deployed: deployed.map(Stamp::new),
        }
    }

    fn decision(id: &str, time: i128, features: &[&str], model: Option<&str>) -> DecisionDecl {
        DecisionDecl {
            id: id.into(),
            time: Stamp::new(time),
            feature_cutoff: Some(Stamp::new(time)),
            features: features.iter().map(|s| s.to_string()).collect(),
            model: model.map(|s| s.to_string()),
        }
    }

    #[test]
    fn validate_clean_manifest_ok() {
        let m = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![op("op1", OperatorKind::Derive, &["src1"])],
            vec![model("m1", &["op1"], 60, Some(70))],
            vec![decision("dec1", 100, &["op1"], Some("m1"))],
        );
        assert!(Lineage::validate(&m).is_ok());
    }

    #[test]
    fn validate_rejects_duplicate_source_id() {
        let m = manifest(
            vec![
                source("src1", Some(0), Some(50)),
                source("src1", Some(0), Some(50)),
            ],
            vec![],
            vec![],
            vec![],
        );
        let err = Lineage::validate(&m).unwrap_err();
        assert!(err.contains("duplicate source id"), "got {}", err);
    }

    #[test]
    fn validate_rejects_duplicate_operator_model_and_decision_ids() {
        let dup_op = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![
                op("op1", OperatorKind::Derive, &["src1"]),
                op("op1", OperatorKind::Derive, &["src1"]),
            ],
            vec![],
            vec![],
        );
        assert!(Lineage::validate(&dup_op)
            .unwrap_err()
            .contains("duplicate operator id"));

        let dup_model = manifest(
            vec![],
            vec![],
            vec![model("m1", &[], 1, Some(2)), model("m1", &[], 1, Some(2))],
            vec![],
        );
        assert!(Lineage::validate(&dup_model)
            .unwrap_err()
            .contains("duplicate model id"));

        let dup_decision = manifest(
            vec![],
            vec![],
            vec![],
            vec![
                decision("dec1", 10, &[], None),
                decision("dec1", 20, &[], None),
            ],
        );
        assert!(Lineage::validate(&dup_decision)
            .unwrap_err()
            .contains("duplicate decision id"));
    }

    #[test]
    fn validate_rejects_unknown_operator_input() {
        let m = manifest(
            vec![],
            vec![op("op1", OperatorKind::Derive, &["ghost"])],
            vec![],
            vec![],
        );
        let err = Lineage::validate(&m).unwrap_err();
        assert!(err.contains("unknown reference in operator"), "got {}", err);
    }

    #[test]
    fn validate_rejects_unknown_model_input() {
        let m = manifest(
            vec![],
            vec![],
            vec![model("m1", &["ghost"], 10, Some(20))],
            vec![],
        );
        let err = Lineage::validate(&m).unwrap_err();
        assert!(err.contains("unknown reference in model"), "got {}", err);
    }

    #[test]
    fn validate_rejects_operator_cycle() {
        let m = manifest(
            vec![],
            vec![
                op("op1", OperatorKind::Derive, &["op2"]),
                op("op2", OperatorKind::Derive, &["op1"]),
            ],
            vec![],
            vec![],
        );
        let err = Lineage::validate(&m).unwrap_err();
        assert!(err.contains("cycle"), "got {}", err);
    }

    #[test]
    fn has_cycle_detects_and_clears() {
        let acyclic = vec![
            op("op1", OperatorKind::Derive, &[]),
            op("op2", OperatorKind::Derive, &["op1"]),
        ];
        assert!(!Lineage::has_cycle(&acyclic));

        let cyclic = vec![
            op("op1", OperatorKind::Derive, &["op2"]),
            op("op2", OperatorKind::Derive, &["op1"]),
        ];
        assert!(Lineage::has_cycle(&cyclic));
    }

    #[test]
    fn topological_order_places_dependencies_first() {
        let ops = vec![
            op("op2", OperatorKind::Derive, &["op1"]),
            op("op1", OperatorKind::Derive, &["src1"]),
        ];
        let ordered = Lineage::topological_order(&ops);
        let ids: Vec<&str> = ordered.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, vec!["op1", "op2"]);
    }

    #[test]
    fn topological_order_is_lexicographic_for_independent_operators() {
        // Declared out of lexicographic order; topological order must be canonical.
        let ops = vec![
            op("op_b", OperatorKind::Derive, &[]),
            op("op_a", OperatorKind::Derive, &[]),
        ];
        let ordered = Lineage::topological_order(&ops);
        let ids: Vec<&str> = ordered.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, vec!["op_a", "op_b"]);
    }

    #[test]
    fn topological_order_is_canonical_with_dependent_and_independent() {
        // op_c depends on op_a; op_a and op_b are independent. Declared in
        // arbitrary order to prove the result is canonical.
        let ops = vec![
            op("op_c", OperatorKind::Derive, &["op_a"]),
            op("op_b", OperatorKind::Derive, &[]),
            op("op_a", OperatorKind::Derive, &[]),
        ];
        let ordered = Lineage::topological_order(&ops);
        let ids: Vec<&str> = ordered.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, vec!["op_a", "op_b", "op_c"]);

        // Dependency must precede its dependent, and repeated calls are stable.
        let pos_a = ids.iter().position(|&id| id == "op_a").unwrap();
        let pos_c = ids.iter().position(|&id| id == "op_c").unwrap();
        assert!(pos_a < pos_c);

        let again: Vec<&str> = Lineage::topological_order(&ops)
            .iter()
            .map(|o| o.id.as_str())
            .collect();
        assert_eq!(ids, again);
    }

    #[test]
    fn compute_intervals_maps_sources_operators_models_decisions() {
        let m = manifest(
            vec![
                source("src1", Some(10), Some(20)),
                source("src_unbounded", None, None),
            ],
            vec![
                op("op_derive", OperatorKind::Derive, &["src1"]),
                op("op_window", OperatorKind::Window, &["src1"]),
            ],
            vec![model("m1", &["src1"], 40, Some(50))],
            vec![decision("dec1", 100, &[], None)],
        );
        let intervals = Lineage::compute_intervals(&m);

        assert_eq!(
            intervals.get("src1"),
            Some(&Interval::Closed {
                lo: Ext::Finite(Stamp::new(10)),
                hi: Ext::Finite(Stamp::new(20)),
            })
        );
        assert_eq!(
            intervals.get("op_derive"),
            Some(&Interval::Closed {
                lo: Ext::Finite(Stamp::new(10)),
                hi: Ext::Finite(Stamp::new(20)),
            })
        );
        // Non-Derive operators are not inserted into the map.
        assert!(!intervals.contains_key("op_window"));
        assert_eq!(
            intervals.get("src_unbounded"),
            Some(&Interval::Closed {
                lo: Ext::NegInf,
                hi: Ext::PosInf,
            })
        );
        assert_eq!(
            intervals.get("m1"),
            Some(&Interval::Closed {
                lo: Ext::Finite(Stamp::new(40)),
                hi: Ext::PosInf,
            })
        );
        assert_eq!(
            intervals.get("dec1"),
            Some(&Interval::Closed {
                lo: Ext::Finite(Stamp::new(100)),
                hi: Ext::PosInf,
            })
        );
    }

    #[test]
    fn derive_over_unknown_or_non_derive_input_is_unknown() {
        let m = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![
                op("op_window", OperatorKind::Window, &["src1"]),
                op("op_derive", OperatorKind::Derive, &["op_window"]),
            ],
            vec![],
            vec![],
        );
        let intervals = Lineage::compute_intervals(&m);
        assert_eq!(intervals.get("op_derive"), Some(&Interval::Unknown));
    }

    #[test]
    fn derive_with_no_inputs_is_unknown() {
        let m = manifest(
            vec![],
            vec![op("op_empty", OperatorKind::Derive, &[])],
            vec![],
            vec![],
        );
        let intervals = Lineage::compute_intervals(&m);
        // Empty inputs start as lo=PosInf / hi=NegInf -> inverted -> Unknown.
        assert_eq!(intervals.get("op_empty"), Some(&Interval::Unknown));
    }

    #[test]
    fn new_and_default_lineage_exist() {
        let _ = Lineage::new();
        fn assert_default<T: Default>() {}
        assert_default::<Lineage>();
    }

    #[test]
    fn validate_rejects_unsupported_schema_version() {
        for version in [0u32, 2] {
            let mut m = manifest(
                vec![source("src1", Some(0), Some(50))],
                vec![],
                vec![],
                vec![decision("dec1", 100, &[], None)],
            );
            m.schema_version = version;
            let err = Lineage::validate(&m).unwrap_err();
            assert!(
                err.contains("unsupported schema_version"),
                "version {}: got {}",
                version,
                err
            );
        }
    }

    #[test]
    fn validate_rejects_duplicate_vintage_ids() {
        let mut m = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![decision("dec1", 100, &[], None)],
        );
        let vintage = |id: &str| tlb_manifest::VintageSource {
            id: id.to_string(),
            path: "vintages".to_string(),
            release_field: String::new(),
            valid_from_field: String::new(),
            valid_to_field: String::new(),
            value_field: String::new(),
        };
        m.vintages = Some(vec![vintage("dup"), vintage("dup")]);
        let err = Lineage::validate(&m).unwrap_err();
        assert!(err.contains("duplicate vintage id"), "got {}", err);

        // Distinct vintage ids pass even if they are not declared as sources.
        m.vintages = Some(vec![vintage("v1"), vintage("v2")]);
        assert!(Lineage::validate(&m).is_ok());
    }

    fn vintage_decl(id: &str) -> tlb_manifest::VintageSource {
        tlb_manifest::VintageSource {
            id: id.to_string(),
            path: "vintages".to_string(),
            release_field: String::new(),
            valid_from_field: String::new(),
            valid_to_field: String::new(),
            value_field: String::new(),
        }
    }

    #[test]
    fn validate_rejects_empty_ids_for_all_entity_types() {
        let empty_source = manifest(
            vec![source("   ", Some(0), Some(50))],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(
            Lineage::validate(&empty_source).unwrap_err(),
            "empty source id"
        );

        let empty_op = manifest(
            vec![],
            vec![op("", OperatorKind::Derive, &[])],
            vec![],
            vec![],
        );
        assert_eq!(
            Lineage::validate(&empty_op).unwrap_err(),
            "empty operator id"
        );

        let empty_model = manifest(vec![], vec![], vec![model(" \t", &[], 1, Some(2))], vec![]);
        assert_eq!(
            Lineage::validate(&empty_model).unwrap_err(),
            "empty model id"
        );

        let empty_decision = manifest(vec![], vec![], vec![], vec![decision("", 10, &[], None)]);
        assert_eq!(
            Lineage::validate(&empty_decision).unwrap_err(),
            "empty decision id"
        );

        let mut empty_vintage = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![decision("dec1", 100, &[], None)],
        );
        empty_vintage.vintages = Some(vec![vintage_decl("  ")]);
        assert_eq!(
            Lineage::validate(&empty_vintage).unwrap_err(),
            "empty vintage id"
        );

        // A clean manifest with all id kinds non-empty still passes.
        let mut clean = manifest(
            vec![source("src1", Some(0), Some(50))],
            vec![op("op1", OperatorKind::Derive, &["src1"])],
            vec![model("m1", &["op1"], 60, Some(70))],
            vec![decision("dec1", 100, &["op1"], Some("m1"))],
        );
        clean.vintages = Some(vec![vintage_decl("v1")]);
        assert!(Lineage::validate(&clean).is_ok());
    }

    #[test]
    fn topological_order_chain_of_200_in_reverse_is_linear_and_correct() {
        let mut ops: Vec<OperatorDecl> = Vec::with_capacity(200);
        for i in (0..200).rev() {
            let id = format!("op_{:03}", i);
            let inputs = if i == 0 {
                vec![]
            } else {
                vec![format!("op_{:03}", i - 1)]
            };
            ops.push(OperatorDecl {
                id,
                kind: OperatorKind::Derive,
                inputs,
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            });
        }
        let ordered = Lineage::topological_order(&ops);
        assert_eq!(ordered.len(), 200);
        assert_eq!(ordered[0].id, "op_000");
        assert_eq!(ordered[199].id, "op_199");
        let pos: HashMap<&str, usize> = ordered
            .iter()
            .enumerate()
            .map(|(i, o)| (o.id.as_str(), i))
            .collect();
        for i in 1..200 {
            let prev = format!("op_{:03}", i - 1);
            let cur = format!("op_{:03}", i);
            assert!(
                pos[prev.as_str()] < pos[cur.as_str()],
                "dependency {} must precede {}",
                prev,
                cur
            );
        }
    }

    #[test]
    fn topological_order_independent_operator_keeps_canonical_position() {
        let mut ops = Vec::new();
        for i in (0..50).rev() {
            let id = format!("op_{:03}", i);
            let inputs = if i == 0 {
                vec![]
            } else {
                vec![format!("op_{:03}", i - 1)]
            };
            ops.push(OperatorDecl {
                id,
                kind: OperatorKind::Derive,
                inputs,
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            });
        }
        ops.push(op("aaa_ind", OperatorKind::Derive, &[]));
        let ordered = Lineage::topological_order(&ops);
        let ids: Vec<&str> = ordered.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids.len(), 51);
        // Independent root lexicographically first is emitted first; the
        // remaining chain follows in topological order.
        assert_eq!(ids[0], "aaa_ind");
        assert_eq!(ids[1], "op_000");
        assert_eq!(ids[50], "op_049");
    }
}
