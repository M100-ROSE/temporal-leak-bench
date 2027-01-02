use std::collections::{HashMap, HashSet, VecDeque};
use tlb_core::{Ext, Finding, Interval, Verdict};
use tlb_dataset::DatasetStore;
use tlb_lineage::Lineage;
use tlb_manifest::{CmpPolicy, ModelDecl, PipelineManifest, SourceRole};

pub struct StructuralDetector;

/// Returns true iff the dependency `dep` is fully available before `limit`.
/// For features, checks `interval.hi` against `limit` (strict: hi < limit,
/// weak: hi <= limit). For model inputs, checks `interval.lo` <= `limit`.
/// Missing or unknown intervals yield false; non-Derive operator entries
/// are not present in the interval map and therefore yield false.
fn verify_dependency(
    intervals: &HashMap<String, Interval>,
    dep: &str,
    limit: i128,
    policy: CmpPolicy,
) -> bool {
    match intervals.get(dep) {
        Some(Interval::Closed { lo: _, hi }) => match *hi {
            Ext::Finite(t) => {
                let latest = t.0;
                match policy {
                    CmpPolicy::Strict => latest < limit,
                    CmpPolicy::Weak => latest <= limit,
                }
            }
            Ext::PosInf | Ext::NegInf => false,
        },
        Some(_) | None => false,
    }
}

/// Feature availability check: the feature's interval.hi must be strictly
/// before `decision_time` under the comparison policy.
fn verify_feature(
    intervals: &HashMap<String, Interval>,
    feature: &str,
    decision_time: i128,
    policy: CmpPolicy,
) -> bool {
    verify_dependency(intervals, feature, decision_time, policy)
}

/// Returns true iff `feature` is fully available for a decision at `decision_time`
/// under the comparison `policy` and optional `feature_cutoff` (same rule as L1).
pub fn verify_feature_availability(
    intervals: &HashMap<String, Interval>,
    feature: &str,
    decision_time: i128,
    feature_cutoff: Option<i128>,
    policy: CmpPolicy,
) -> bool {
    if !verify_feature(intervals, feature, decision_time, policy) {
        return false;
    }
    if let Some(cutoff) = feature_cutoff {
        if let Some(Interval::Closed {
            hi: Ext::Finite(t), ..
        }) = intervals.get(feature)
        {
            if t.0 > cutoff {
                return false;
            }
        }
    }
    true
}

/// Model input check: the input's interval.lo must be <= `fit_completion`
/// (data existed by fit time).
fn verify_model_input(
    intervals: &HashMap<String, Interval>,
    input: &str,
    fit_completion: i128,
) -> bool {
    match intervals.get(input) {
        Some(Interval::Closed { lo, .. }) => match *lo {
            Ext::Finite(t) => t.0 <= fit_completion,
            Ext::NegInf => true,
            Ext::PosInf => false,
        },
        Some(_) | None => false,
    }
}

/// Decision-time check for a model: fit_completion must not be after
/// decision_time, deployed must exist and not be after decision_time, and
/// deployed must not be before fit_completion.
fn verify_decision_time(
    fit_completion: i128,
    deployed: Option<i128>,
    decision_time: i128,
    policy: CmpPolicy,
) -> bool {
    // fit_completion vs decision_time
    let fit_ok = match policy {
        CmpPolicy::Strict => fit_completion < decision_time,
        CmpPolicy::Weak => fit_completion <= decision_time,
    };
    if !fit_ok {
        return false;
    }
    // deployed checks
    match deployed {
        None => false,
        Some(d) => {
            // deployed must not be after decision_time
            let dep_ok = match policy {
                CmpPolicy::Strict => d < decision_time,
                CmpPolicy::Weak => d <= decision_time,
            };
            if !dep_ok {
                return false;
            }
            // deployed must not be before fit_completion
            d >= fit_completion
        }
    }
}

impl StructuralDetector {
    pub fn new() -> Self {
        Self
    }

    /// Operators whose interval depends on a fit parameter contaminated by data
    /// that arrived after the fit closed (`input hi > closed_at`).
    ///
    /// A fit is contaminated when it has non-empty `inputs`, `closed_at = Some(t)`
    /// and any scoped input has a finite upper bound greater than `t`. The
    /// contamination propagates to every `Transform` that consumes it directly
    /// or transitively through other transforms.
    fn contaminated_fit_dependents(manifest: &PipelineManifest) -> HashSet<String> {
        let intervals = Lineage::compute_intervals(manifest);
        let mut contaminated: HashSet<String> = HashSet::new();
        for op in &manifest.operators {
            if op.kind != tlb_manifest::OperatorKind::Fit || op.inputs.is_empty() {
                continue;
            }
            let Some(closed_at) = op.closed_at else {
                continue;
            };
            let late = op.inputs.iter().any(|input| {
                matches!(
                    intervals.get(input),
                    Some(Interval::Closed {
                        hi: Ext::Finite(h),
                        ..
                    }) if h.0 > closed_at.0
                )
            });
            if late {
                contaminated.insert(op.id.clone());
            }
        }
        if contaminated.is_empty() {
            return contaminated;
        }

        // Propagate to transforms that consume contaminated fit operands.
        loop {
            let mut changed = false;
            for op in &manifest.operators {
                if op.kind != tlb_manifest::OperatorKind::Transform {
                    continue;
                }
                if contaminated.contains(&op.id) {
                    continue;
                }
                if op.inputs.iter().any(|input| contaminated.contains(input)) {
                    contaminated.insert(op.id.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // Only transforms are reported as decision features; fits themselves
        // are not transformed (fit ids stay unresolved/Indeterminate).
        contaminated
            .into_iter()
            .filter(|id| {
                manifest
                    .operators
                    .iter()
                    .any(|op| op.id == *id && op.kind == tlb_manifest::OperatorKind::Transform)
            })
            .collect()
    }

    fn detect_l1_with(
        manifest: &PipelineManifest,
        intervals: &HashMap<String, Interval>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        let contaminated = Self::contaminated_fit_dependents(manifest);

        for decision in &manifest.decisions {
            let decision_time = decision.time.0;
            let cutoff = decision.feature_cutoff.map(|c| c.0);
            let policy = manifest.task.comparison;

            for feature in &decision.features {
                if contaminated.contains(feature.as_str()) {
                    findings.push(Finding {
                        class: "L1".to_string(),
                        verdict: Verdict::Violation,
                        decision_id: Some(decision.id.clone()),
                    });
                    break;
                }
                let finite_upper = matches!(
                    intervals.get(feature),
                    Some(Interval::Closed {
                        hi: Ext::Finite(_),
                        ..
                    })
                );
                if !finite_upper {
                    // Declared but unresolved ids (non-Derive operators, derives
                    // over unresolved inputs, or sources without availability)
                    // are reported as L3 Indeterminate instead of a proven L1
                    // violation. Undeclared feature ids remain an I6/L1 failure.
                    if manifest.sources.iter().any(|s| s.id == *feature)
                        || manifest.operators.iter().any(|o| o.id == *feature)
                        || manifest.models.iter().any(|m| m.id == *feature)
                    {
                        continue;
                    }
                    findings.push(Finding {
                        class: "L1".to_string(),
                        verdict: Verdict::Violation,
                        decision_id: Some(decision.id.clone()),
                    });
                    break;
                }

                let leak =
                    !verify_feature_availability(intervals, feature, decision_time, cutoff, policy);

                if leak {
                    findings.push(Finding {
                        class: "L1".to_string(),
                        verdict: Verdict::Violation,
                        decision_id: Some(decision.id.clone()),
                    });
                    break;
                }
            }
        }

        findings
    }

    /// L1: feature availability (`latest`, capped by `feature_cutoff`) must not
    /// exceed the decision instant under the configured comparison policy.
    /// Declared but unresolved ids are left to L3 (`Indeterminate`); undeclared
    /// feature ids are a violation. Missing or unknown data is never PASS.
    pub fn detect_l1(manifest: &PipelineManifest) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        Self::detect_l1_with(manifest, &intervals)
    }

    /// L2: model inputs must have existed by fit time, fit_completion must not
    /// be after the decision instant, and deployed must exist and not be after
    /// the decision instant.
    ///
    /// Emits at most one finding per decision: `Violation` if any check fails,
    /// or `Indeterminate` if the decision references a model id that is not
    /// declared in the manifest.
    fn model_index(manifest: &PipelineManifest) -> HashMap<&str, &ModelDecl> {
        manifest.models.iter().map(|m| (m.id.as_str(), m)).collect()
    }

    fn detect_l2_with(
        manifest: &PipelineManifest,
        intervals: &HashMap<String, Interval>,
        models: &HashMap<&str, &ModelDecl>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0;

            if let Some(model_id) = &decision.model {
                match models.get(model_id.as_str()).copied() {
                    Some(model) => {
                        let fit = model.fit_completion.0;
                        let deployed = model.deployed.map(|d| d.0);
                        let policy = manifest.task.comparison;

                        let mut violated = false;

                        // Check each model input: data must have existed by fit time.
                        // A source/derived interval with no availability bounds at
                        // all (`[-inf, +inf]`) is not proof of availability: the
                        // model may have been trained on data that did not exist yet.
                        for input in &model.inputs {
                            let unbounded = matches!(
                                intervals.get(input),
                                Some(Interval::Closed {
                                    lo: Ext::NegInf,
                                    hi: Ext::PosInf
                                })
                            );
                            if unbounded || !verify_model_input(intervals, input, fit) {
                                violated = true;
                            }
                        }

                        // fit_completion / deployed checks against decision time
                        if !verify_decision_time(fit, deployed, decision_time, policy) {
                            violated = true;
                        }

                        if violated {
                            findings.push(Finding {
                                class: "L2".to_string(),
                                verdict: Verdict::Violation,
                                decision_id: Some(decision.id.clone()),
                            });
                        }
                    }
                    None => {
                        findings.push(Finding {
                            class: "L2".to_string(),
                            verdict: Verdict::Indeterminate,
                            decision_id: Some(decision.id.clone()),
                        });
                    }
                }
            }
        }

        findings
    }

    pub fn detect_l2(manifest: &PipelineManifest) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        let models = Self::model_index(manifest);
        Self::detect_l2_with(manifest, &intervals, &models)
    }

    /// Returns all ids that carry the label mark, either declared directly on a
    /// source via `role: "label"` or propagated transitively through operators.
    ///
    /// Uses a BFS over the input→consumer adjacency built once (`O(V + E)`).
    fn label_ids(manifest: &PipelineManifest) -> HashSet<&str> {
        let mut consumers: HashMap<&str, Vec<&str>> = HashMap::new();
        for op in &manifest.operators {
            for input in &op.inputs {
                consumers
                    .entry(input.as_str())
                    .or_default()
                    .push(op.id.as_str());
            }
        }

        let mut labels: HashSet<&str> = HashSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        for source in &manifest.sources {
            if source.role == Some(SourceRole::Label) && labels.insert(source.id.as_str()) {
                queue.push_back(source.id.as_str());
            }
        }
        while let Some(current) = queue.pop_front() {
            if let Some(ops) = consumers.get(current) {
                for &op_id in ops {
                    if labels.insert(op_id) {
                        queue.push_back(op_id);
                    }
                }
            }
        }

        labels
    }

    fn detect_l6_with(manifest: &PipelineManifest, labeled: &HashSet<&str>) -> Vec<Finding> {
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            if decision
                .features
                .iter()
                .any(|f| labeled.contains(f.as_str()))
            {
                findings.push(Finding {
                    class: "L6".to_string(),
                    verdict: Verdict::Violation,
                    decision_id: Some(decision.id.clone()),
                });
            }
        }

        findings
    }

    /// L6: label must be declared via source field (`role: "label"`) and cannot be used as a feature,
    /// even transitively through operators.
    pub fn detect_l6(manifest: &PipelineManifest) -> Vec<Finding> {
        let labeled = Self::label_ids(manifest);
        Self::detect_l6_with(manifest, &labeled)
    }

    /// L3: feature availability vs decision deadline (contaminated
    /// normalization path).
    ///
    /// A feature whose interval is a closed range with a finite upper bound
    /// that violates the comparison policy or the feature cutoff is a
    /// `Violation`. A feature whose interval cannot be resolved (missing or
    /// unknown) is `Indeterminate` — never CertifiedSafe.
    fn detect_l3_with(
        manifest: &PipelineManifest,
        intervals: &HashMap<String, Interval>,
    ) -> Vec<Finding> {
        let policy = manifest.task.comparison;
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0;
            let cutoff = decision.feature_cutoff.map(|c| c.0);

            for feature in &decision.features {
                match intervals.get(feature) {
                    Some(Interval::Closed {
                        hi: Ext::Finite(t), ..
                    }) => {
                        let latest = t.0;
                        let violates = match policy {
                            CmpPolicy::Strict => latest >= decision_time,
                            CmpPolicy::Weak => latest > decision_time,
                        } || cutoff.is_some_and(|c| latest > c);
                        if violates {
                            findings.push(Finding {
                                class: "L3".to_string(),
                                verdict: Verdict::Violation,
                                decision_id: Some(decision.id.clone()),
                            });
                            break;
                        }
                    }
                    _ => {
                        findings.push(Finding {
                            class: "L3".to_string(),
                            verdict: Verdict::Indeterminate,
                            decision_id: Some(decision.id.clone()),
                        });
                        break;
                    }
                }
            }
        }

        findings
    }

    pub fn detect_l3(
        manifest: &PipelineManifest,
        _dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        Self::detect_l3_with(manifest, &intervals)
    }

    /// L5: vintage chain validation (invariant I5).
    ///
    /// Revisable series are declared in `manifest.vintages`. For every decision
    /// whose features or model inputs reference a revisable series:
    /// - if the vintage chain for the referenced series is absent, or has no
    ///   revision whose valid interval covers the decision instant, emit
    ///   `Indeterminate` (MissingVintageChain) — never CertifiedSafe;
    /// - if the revision with the greatest `release_time` among those covering
    ///   the decision instant was released after the deadline
    ///   (`feature_cutoff` when present, else the decision time), emit a
    ///   `StructuralProof` violation.
    fn detect_l5_with(
        manifest: &PipelineManifest,
        models: &HashMap<&str, &ModelDecl>,
        dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        let coll: std::collections::BTreeSet<&str> = manifest
            .vintages
            .as_ref()
            .map(|vs| vs.iter().map(|v| v.id.as_str()).collect())
            .unwrap_or_default();

        if coll.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let time = decision.time.0;
            let deadline = decision.feature_cutoff.map(|c| c.0).unwrap_or(time);

            let mut deps: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
            for feature in &decision.features {
                if coll.contains(feature.as_str()) {
                    deps.insert(feature.as_str());
                }
            }
            if let Some(model_id) = &decision.model {
                if coll.contains(model_id.as_str()) {
                    deps.insert(model_id.as_str());
                }
                if let Some(model) = models.get(model_id.as_str()).copied() {
                    for input in &model.inputs {
                        if coll.contains(input.as_str()) {
                            deps.insert(input.as_str());
                        }
                    }
                }
            }

            if deps.is_empty() {
                continue;
            }

            let mut violation = false;
            let mut missing = false;

            match dataset_store {
                None => {
                    missing = true;
                }
                Some(store) => {
                    for &dep in &deps {
                        let chain = match store.get_chain(dep) {
                            Some(c) => c,
                            None => {
                                missing = true;
                                continue;
                            }
                        };

                        // Latest revision (greatest release_time) whose
                        // valid_interval covers the decision instant.
                        let consumed = chain
                            .revisions()
                            .iter()
                            .filter(|v| match &v.valid_interval {
                                Interval::Closed { lo, hi } => {
                                    let tstamp = Ext::Finite(tlb_core::Stamp::new(time));
                                    lo.cmp(&tstamp) != std::cmp::Ordering::Greater
                                        && hi.cmp(&tstamp) != std::cmp::Ordering::Less
                                }
                                _ => false,
                            })
                            .max_by_key(|v| v.release_time);

                        match consumed {
                            Some(c) => {
                                if c.release_time > deadline {
                                    // The revision covering t was only released
                                    // after the deadline → structural leak.
                                    violation = true;
                                }
                            }
                            None => {
                                // Chain incomplete for this instant → MissingVintageChain.
                                missing = true;
                            }
                        }
                    }
                }
            }

            if violation {
                findings.push(Finding {
                    class: "L5".to_string(),
                    verdict: Verdict::StructuralProof,
                    decision_id: Some(decision.id.clone()),
                });
            } else if missing {
                findings.push(Finding {
                    class: "L5".to_string(),
                    verdict: Verdict::Indeterminate,
                    decision_id: Some(decision.id.clone()),
                });
            }
        }

        findings
    }

    pub fn detect_l5(
        manifest: &PipelineManifest,
        dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        let models = Self::model_index(manifest);
        Self::detect_l5_with(manifest, &models, dataset_store)
    }

    /// L7: label availability check.
    ///
    /// A label consumed as a feature must be fully available before the
    /// decision deadline; a label interval that cannot be resolved is
    /// `Indeterminate`.
    fn detect_l7_with(
        manifest: &PipelineManifest,
        intervals: &HashMap<String, Interval>,
        labeled: &HashSet<&str>,
    ) -> Vec<Finding> {
        let policy = manifest.task.comparison;

        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0;
            let cutoff = decision.feature_cutoff.map(|c| c.0);

            for feature in &decision.features {
                if !labeled.contains(feature.as_str()) {
                    continue;
                }
                match intervals.get(feature) {
                    Some(Interval::Closed {
                        hi: Ext::Finite(t), ..
                    }) => {
                        let latest = t.0;
                        let violates = match policy {
                            CmpPolicy::Strict => latest >= decision_time,
                            CmpPolicy::Weak => latest > decision_time,
                        } || cutoff.is_some_and(|c| latest > c);
                        if violates {
                            findings.push(Finding {
                                class: "L7".to_string(),
                                verdict: Verdict::Violation,
                                decision_id: Some(decision.id.clone()),
                            });
                            break;
                        }
                    }
                    _ => {
                        findings.push(Finding {
                            class: "L7".to_string(),
                            verdict: Verdict::Indeterminate,
                            decision_id: Some(decision.id.clone()),
                        });
                        break;
                    }
                }
            }
        }

        findings
    }

    pub fn detect_l7(
        manifest: &PipelineManifest,
        _dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        let labeled = Self::label_ids(manifest);
        let intervals = Lineage::compute_intervals(manifest);
        Self::detect_l7_with(manifest, &intervals, &labeled)
    }

    /// L8: model input availability vs decision time.
    ///
    /// If an input's interval has a finite upper bound after the decision
    /// instant → `Violation`. If the input interval is missing/unknown →
    /// `Indeterminate`.
    fn detect_l8_with(
        manifest: &PipelineManifest,
        intervals: &HashMap<String, Interval>,
        models: &HashMap<&str, &ModelDecl>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        for decision in &manifest.decisions {
            let decision_time = decision.time.0;

            if let Some(model_id) = &decision.model {
                if let Some(model) = models.get(model_id.as_str()).copied() {
                    let mut verdict: Option<Verdict> = None;
                    for input in &model.inputs {
                        match intervals.get(input) {
                            Some(Interval::Closed {
                                hi: Ext::Finite(t), ..
                            }) => {
                                if t.0 > decision_time {
                                    verdict = Some(Verdict::Violation);
                                    break;
                                }
                            }
                            _ => {
                                if verdict.is_none() {
                                    verdict = Some(Verdict::Indeterminate);
                                }
                            }
                        }
                    }
                    if let Some(v) = verdict {
                        findings.push(Finding {
                            class: "L8".to_string(),
                            verdict: v,
                            decision_id: Some(decision.id.clone()),
                        });
                    }
                }
            }
        }

        findings
    }

    pub fn detect_l8(
        manifest: &PipelineManifest,
        _dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        let intervals = Lineage::compute_intervals(manifest);
        let models = Self::model_index(manifest);
        Self::detect_l8_with(manifest, &intervals, &models)
    }

    /// L10: evidence-backed lookups per decision feature.
    ///
    /// Without a dataset store or without any declared evidence lookup, L10
    /// emits nothing (preserving fixtures that do not use evidence). Entry
    /// counts are never used as a heuristic: each lookup is evaluated from
    /// its facts against the decision deadline (`feature_cutoff`, else `time`).
    fn detect_l10_with(
        manifest: &PipelineManifest,
        dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        let Some(store) = dataset_store else {
            return Vec::new();
        };
        if store.evidence().is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for decision in &manifest.decisions {
            let deadline = decision
                .feature_cutoff
                .map(|c| c.0)
                .unwrap_or(decision.time.0);
            for feature in &decision.features {
                let lookups = store.evidence().lookups_for(feature);
                if lookups.is_empty() {
                    continue;
                }
                let mut worst: Option<Verdict> = None;
                for lookup in lookups {
                    let verdict = match lookup.policy {
                        tlb_dataset::evidence::LookupPolicy::StrictAsOf => {
                            if lookup.facts.iter().any(|f| f.release_time <= deadline) {
                                None
                            } else {
                                Some(Verdict::Indeterminate)
                            }
                        }
                        tlb_dataset::evidence::LookupPolicy::LatestWins => {
                            match lookup.facts.iter().map(|f| f.release_time).max() {
                                None => Some(Verdict::Indeterminate),
                                Some(latest) if latest > deadline => Some(Verdict::Violation),
                                Some(_) => None,
                            }
                        }
                    };
                    if let Some(v) = verdict {
                        let rank = |verdict: Verdict| match verdict {
                            Verdict::Violation => 3,
                            Verdict::StructuralProof => 2,
                            Verdict::Indeterminate => 1,
                            Verdict::CertifiedSafe => 0,
                        };
                        if worst.map(|w| rank(v) > rank(w)).unwrap_or(true) {
                            worst = Some(v);
                        }
                    }
                }
                if let Some(verdict) = worst {
                    findings.push(Finding {
                        class: "L10".to_string(),
                        verdict,
                        decision_id: Some(decision.id.clone()),
                    });
                }
            }
        }
        findings
    }

    pub fn detect_l10(
        manifest: &PipelineManifest,
        dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        Self::detect_l10_with(manifest, dataset_store)
    }

    /// Stub for L9 – no specific logic required; returns empty.
    pub fn detect_l9(_manifest: &PipelineManifest) -> Vec<Finding> {
        Vec::new()
    }

    /// Executa todas as checagens estruturais e retorna os findings.
    ///
    /// Findings idênticos são deduplicados pela chave
    /// `(class, verdict, decision_id)`, preservando a primeira ocorrência e a
    /// ordem original de emissão (ex.: duas decisões com o mesmo id e a mesma
    /// feature desconhecida produzem um único finding `L3` `Indeterminate`).
    /// L10 está não implementada e não contribui findings.
    pub fn run_checks(
        manifest: &PipelineManifest,
        dataset_store: Option<&DatasetStore>,
    ) -> Vec<Finding> {
        // Precompute shared derived data once for all detectors.
        let intervals = Lineage::compute_intervals(manifest);
        let labels = Self::label_ids(manifest);
        let models = Self::model_index(manifest);

        let mut results = Vec::new();
        results.extend(Self::detect_l1_with(manifest, &intervals));
        results.extend(Self::detect_l2_with(manifest, &intervals, &models));
        results.extend(Self::detect_l3_with(manifest, &intervals));
        results.extend(Self::detect_l5_with(manifest, &models, dataset_store));
        results.extend(Self::detect_l6_with(manifest, &labels));
        results.extend(Self::detect_l7_with(manifest, &intervals, &labels));
        results.extend(Self::detect_l8_with(manifest, &intervals, &models));
        results.extend(Self::detect_l10_with(manifest, dataset_store));
        if dataset_store.is_some() {
            results.extend(Self::detect_l9(manifest));
        }

        let mut seen: HashSet<(String, Verdict, Option<String>)> = HashSet::new();
        let mut deduped = Vec::new();
        for finding in results {
            let key = (
                finding.class.clone(),
                finding.verdict,
                finding.decision_id.clone(),
            );
            if seen.insert(key) {
                deduped.push(finding);
            }
        }
        deduped
    }
}

impl Default for StructuralDetector {
    fn default() -> Self {
        Self::new()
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
        task: tlb_manifest::TaskProfile {
            preset: tlb_manifest::Preset::HistoricalReplay,
            comparison,
        },
        sources: sources
            .into_iter()
            .map(|(id, earliest, latest)| tlb_manifest::SourceDecl {
                id: id.to_string(),
                role: None,
                value: None,
                availability: tlb_manifest::Availability {
                    earliest: earliest.map(tlb_core::Stamp::new),
                    latest: latest.map(tlb_core::Stamp::new),
                },
            })
            .collect(),
        operators,
        models,
        decisions,
        vintages: None,
        protocol_log: None,
        order_by: None,
        label_availability: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::from_str;
    use tlb_core::Stamp;
    use tlb_manifest::{CmpPolicy, DecisionDecl, OperatorDecl, OperatorKind};

    #[test]
    fn detect_l1_reports_future_source() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(1000))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L1"),
            "caso 2: source [0,1000] deve vazar"
        );
    }

    #[test]
    fn op_combining_past_and_future_source_leaks() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50)), ("b", Some(200), Some(300))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["a".into(), "b".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L1"),
            "caso 1: op combina [0,50] com [200,300] deve vazar"
        );
    }

    #[test]
    fn op_over_point_source_future_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(200))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["src1".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L1"),
            "caso 3: fonte pontual [200,200] deve vazar"
        );
    }

    #[test]
    fn out_of_order_operators_with_future_source_leak() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![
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
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings
                .iter()
                .any(|f| f.class == "L1" && f.decision_id.as_deref() == Some("dec1")),
            "caso 4: operadores fora de ordem com fonte futura deve vazar"
        );
    }

    #[test]
    fn nonexistent_feature_fails() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["nonexistent".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings
                .iter()
                .any(|f| f.decision_id.as_deref() == Some("dec1")),
            "caso 5: feature que não existe deve reprovar a decisão"
        );
    }

    #[test]
    fn model_fit_before_latest_of_inputs_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(50),
                deployed: None,
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L2"),
            "caso 6: fit_completion=50 < latest das entradas=300 deve vazar"
        );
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
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L6"),
            "caso 7: rótulo usado como feature com outro nome deve vazar (L6)"
        );
    }

    // --- Controles que devem passar ---

    #[test]
    fn direct_past_source_passes() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "controle: fonte [0,50] usada direto não deve vazar"
        );
    }

    #[test]
    fn zscore_over_two_passed_sources_passes() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50)), ("b", Some(0), Some(80))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["a".into(), "b".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "controle: z-score sobre duas fontes passadas não deve vazar"
        );
    }

    #[test]
    fn model_fit_completion_checks_inputs_via_operators() {
        // Modelo fit_completion=50, fonte [200,300] -> deve vazar (L2)
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["src1".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![tlb_manifest::ModelDecl {
                id: "model1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(50),
                deployed: None,
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("model1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L2"),
            "caso 2: modelo fit_completion=50 sobre fonte [200,300] deve vazar"
        );
    }

    #[test]
    fn bug4_fit_completion_equal_decision_time() {
        // Decisão em t=100, strict; modelo fit_completion=100, deployed=150
        // fit_completion == decision_time -> deve vazar (L2) em strict
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "model1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(100),
                deployed: Some(Stamp::new(150)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("model1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings
                .iter()
                .any(|f| f.class == "L2" && f.verdict == Verdict::Violation),
            "bug4: fit_completion=100 com decisão em t=100 deve vazar (L2 Breached)"
        );
    }

    #[test]
    fn bug3_deployed_before_fit_completion() {
        // Decisão em t=100, strict; modelo com deployed=50, fit_completion=100
        // deployed < fit_completion -> deve vazar (L2)
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "model1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(100),
                deployed: Some(Stamp::new(50)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("model1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings
                .iter()
                .any(|f| f.class == "L2" && f.verdict == Verdict::Violation),
            "bug3: deployed=50 < fit_completion=100 deve vazar (L2 Breached)"
        );
    }

    #[test]
    fn bug7_derived_from_point_source_passes() {
        // Decisão em t=100, strict; fonte pontual [10,10], operador Derive
        // latest=10 < decision_time=100 e < cutoff -> deve passar (sem findings)
        let manifest = build_manifest(
            vec![("src1", Some(10), Some(10))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["src1".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "bug7: valor derivado de fonte pontual [10,10] deve passar"
        );
    }

    #[test]
    fn model_trained_and_deployed_before_decision_passes() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(40),
                deployed: Some(Stamp::new(60)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "controle: modelo treinado e implantado antes da decisão não deve vazar"
        );
    }

    #[test]
    fn bug1_cutoff_must_not_reduce_latest() {
        // Decisão em t=100, strict, cutoff=50
        // Fonte [0,80] tem latest=80 > cutoff=50, então deve vazar (L1)
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(80))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(50)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings
                .iter()
                .any(|f| f.class == "L1" && f.verdict == Verdict::Violation),
            "bug1: fonte [0,80] com cutoff=50 deve vazar (L1 Breached)"
        );
    }

    // --- F2: L3 / L5 / L7 / L8 / L10 ---

    fn vintage_source(id: &str) -> tlb_manifest::VintageSource {
        tlb_manifest::VintageSource {
            id: id.to_string(),
            path: "vintages".to_string(),
            release_field: String::new(),
            valid_from_field: String::new(),
            valid_to_field: String::new(),
            value_field: String::new(),
        }
    }

    fn manifest_with_vintage_feature() -> PipelineManifest {
        let mut manifest = build_manifest(
            vec![("series", Some(0), Some(50))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["series".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        manifest.vintages = Some(vec![vintage_source("series")]);
        manifest
    }

    #[test]
    fn l3_unknown_feature_is_indeterminate() {
        let manifest = build_manifest(
            vec![],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Opaque,
                inputs: vec![],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l3(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn l5_missing_dataset_is_indeterminate_never_safe() {
        let manifest = manifest_with_vintage_feature();
        let findings = StructuralDetector::detect_l5(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::Indeterminate));
        let all = StructuralDetector::run_checks(&manifest, None);
        assert!(all
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn l5_revision_released_after_deadline_is_structural_proof() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 150,
            valid_interval: Interval::point(Stamp::new(100)),
            value: "revised".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::StructuralProof));
    }

    #[test]
    fn l5_clean_chain_has_no_findings() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 50,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(
            findings.is_empty(),
            "expected no L5 findings, got {:?}",
            findings
        );
    }

    #[test]
    fn l7_unknown_label_availability_is_indeterminate() {
        let json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [ { "id": "target", "role": "label", "availability": { "earliest": null, "latest": null } } ],
            "operators": [],
            "models": [],
            "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["target"] } ]
        }"#;
        let manifest: PipelineManifest = from_str(json).unwrap();
        let findings = StructuralDetector::detect_l7(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L7" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn l8_unknown_model_input_is_indeterminate() {
        let manifest = build_manifest(
            vec![],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Opaque,
                inputs: vec![],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["op1".into()],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l8(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L8" && f.verdict == Verdict::Indeterminate));
    }

    fn four_inputs_manifest(kind: OperatorKind) -> PipelineManifest {
        build_manifest(
            vec![
                ("a", Some(0), Some(50)),
                ("b", Some(0), Some(50)),
                ("c", Some(0), Some(50)),
                ("d", Some(0), Some(50)),
            ],
            vec![OperatorDecl {
                id: "op1".into(),
                kind,
                inputs: vec!["a".into(), "b".into(), "c".into(), "d".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: None,
            }],
            CmpPolicy::Strict,
        )
    }

    #[test]
    fn conditional_many_inputs_used_by_decision_is_l3_indeterminate_without_l10() {
        let mut manifest = four_inputs_manifest(OperatorKind::Conditional);
        manifest.decisions[0].features = vec!["op1".into()];
        assert!(StructuralDetector::detect_l10(&manifest, None).is_empty());
        let all = StructuralDetector::run_checks(&manifest, None);
        assert!(!all.iter().any(|f| f.class == "L10"), "got {:?}", all);
        assert!(all
            .iter()
            .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn derive_many_available_sources_is_clean_without_l10() {
        let mut manifest = four_inputs_manifest(OperatorKind::Derive);
        manifest.decisions[0].features = vec!["op1".into()];
        assert!(StructuralDetector::detect_l10(&manifest, None).is_empty());
        let all = StructuralDetector::run_checks(&manifest, None);
        assert!(
            all.is_empty(),
            "derive over available sources should be clean, got {:?}",
            all
        );
    }

    // --- Edge cases and helper coverage ---

    #[test]
    fn verify_dependency_handles_missing_and_infinite_bounds() {
        let mut intervals = HashMap::new();
        intervals.insert(
            "ok".to_string(),
            Interval::Closed {
                lo: Ext::Finite(Stamp::new(0)),
                hi: Ext::Finite(Stamp::new(50)),
            },
        );
        intervals.insert(
            "pos".to_string(),
            Interval::Closed {
                lo: Ext::Finite(Stamp::new(0)),
                hi: Ext::PosInf,
            },
        );
        intervals.insert("unknown".to_string(), Interval::Unknown);

        assert!(verify_dependency(&intervals, "ok", 100, CmpPolicy::Strict));
        assert!(verify_dependency(&intervals, "ok", 50, CmpPolicy::Weak));
        assert!(!verify_dependency(&intervals, "ok", 50, CmpPolicy::Strict));
        assert!(!verify_dependency(&intervals, "ok", 49, CmpPolicy::Weak));
        assert!(!verify_dependency(
            &intervals,
            "pos",
            100,
            CmpPolicy::Strict
        ));
        assert!(!verify_dependency(
            &intervals,
            "unknown",
            100,
            CmpPolicy::Strict
        ));
        assert!(!verify_dependency(
            &intervals,
            "missing",
            100,
            CmpPolicy::Weak
        ));
    }

    #[test]
    fn verify_model_input_edge_cases() {
        let mut intervals = HashMap::new();
        intervals.insert(
            "finite".to_string(),
            Interval::Closed {
                lo: Ext::Finite(Stamp::new(10)),
                hi: Ext::PosInf,
            },
        );
        intervals.insert(
            "neg_inf".to_string(),
            Interval::Closed {
                lo: Ext::NegInf,
                hi: Ext::PosInf,
            },
        );
        intervals.insert(
            "pos_inf".to_string(),
            Interval::Closed {
                lo: Ext::PosInf,
                hi: Ext::PosInf,
            },
        );
        intervals.insert("unknown".to_string(), Interval::Unknown);

        assert!(verify_model_input(&intervals, "finite", 10));
        assert!(!verify_model_input(&intervals, "finite", 9));
        assert!(verify_model_input(&intervals, "neg_inf", 0));
        assert!(!verify_model_input(&intervals, "pos_inf", 100));
        assert!(!verify_model_input(&intervals, "unknown", 100));
        assert!(!verify_model_input(&intervals, "missing", 100));
    }

    #[test]
    fn verify_decision_time_edge_cases() {
        assert!(verify_decision_time(50, Some(60), 100, CmpPolicy::Strict));
        assert!(!verify_decision_time(100, Some(60), 100, CmpPolicy::Strict));
        assert!(verify_decision_time(100, Some(100), 100, CmpPolicy::Weak));
        assert!(!verify_decision_time(50, None, 100, CmpPolicy::Strict));
        assert!(!verify_decision_time(50, Some(100), 100, CmpPolicy::Strict));
        assert!(verify_decision_time(50, Some(100), 100, CmpPolicy::Weak));
        assert!(!verify_decision_time(50, Some(40), 100, CmpPolicy::Strict));
    }

    #[test]
    fn l1_weak_policy_allows_equal_latest() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(100))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Weak,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    #[test]
    fn l1_second_feature_leaks_after_clean_first_feature() {
        let manifest = build_manifest(
            vec![("past", Some(0), Some(50)), ("future", Some(0), Some(200))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["past".into(), "future".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l1(&manifest);
        assert!(findings
            .iter()
            .any(|f| f.class == "L1" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l1_missing_feature_is_a_violation() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["ghost".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l1(&manifest);
        assert!(findings
            .iter()
            .any(|f| f.class == "L1" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l2_missing_deployed_is_violation() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(50),
                deployed: None,
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l2(&manifest);
        assert!(findings
            .iter()
            .any(|f| f.class == "L2" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l2_deployed_after_decision_is_violation() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(50),
                deployed: Some(Stamp::new(150)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l2(&manifest);
        assert!(findings
            .iter()
            .any(|f| f.class == "L2" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l2_weak_policy_allows_equal_fit_and_deploy_times() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(100))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(100),
                deployed: Some(Stamp::new(100)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Weak,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    #[test]
    fn l2_strict_policy_rejects_equal_fit_time() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(100),
                deployed: Some(Stamp::new(100)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l2(&manifest);
        assert!(findings
            .iter()
            .any(|f| f.class == "L2" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l2_model_input_with_neg_inf_start_is_available() {
        let manifest = build_manifest(
            vec![("src1", None, Some(50))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    #[test]
    fn l3_clean_and_positive() {
        let clean = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        assert!(StructuralDetector::detect_l3(&clean, None).is_empty());

        let future = build_manifest(
            vec![("src1", Some(0), Some(200))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l3(&future, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L3" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l5_chain_without_covering_revision_is_indeterminate() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 10,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(50)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn l5_stale_consumed_revision_is_structural_proof() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 50,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        chain.add(tlb_core::Vintage {
            release_time: 150,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v2".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::StructuralProof));
    }

    #[test]
    fn l5_out_of_order_chain_still_detects_late_revision() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        // Insert the late revision (release 150) before the earlier one (release 50).
        chain.add(tlb_core::Vintage {
            release_time: 150,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v2".into(),
        });
        chain.add(tlb_core::Vintage {
            release_time: 50,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::StructuralProof));
    }

    #[test]
    fn l5_model_input_revisable_is_checked() {
        let mut manifest = build_manifest(
            vec![("series", Some(0), Some(50))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["series".into()],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        manifest.vintages = Some(vec![vintage_source("series")]);

        // No dataset: chain absent -> Indeterminate.
        let findings = StructuralDetector::detect_l5(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::Indeterminate));

        // Dataset with a valid chain covering the decision instant -> clean.
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 50,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(findings.is_empty(), "unexpected findings: {:?}", findings);
    }

    #[test]
    fn l5_revisable_model_id_is_checked() {
        let mut manifest = build_manifest(
            vec![],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m_rev".into(),
                inputs: vec![],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m_rev".into()),
            }],
            CmpPolicy::Strict,
        );
        manifest.vintages = Some(vec![vintage_source("m_rev")]);
        let findings = StructuralDetector::detect_l5(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn l6_transitive_label_through_operator_is_violation() {
        let json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [ { "id": "target", "role": "label", "availability": { "earliest": 0, "latest": 50 } } ],
            "operators": [ { "id": "op1", "kind": "derive", "inputs": ["target"] } ],
            "models": [],
            "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["op1"] } ]
        }"#;
        let manifest: PipelineManifest = from_str(json).unwrap();
        let findings = StructuralDetector::detect_l6(&manifest);
        assert!(findings
            .iter()
            .any(|f| f.class == "L6" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l7_clean_and_positive() {
        let clean: PipelineManifest = from_str(
            r#"{
                "schema_version": 1,
                "task": { "preset": "historical_replay", "comparison": "strict" },
                "sources": [ { "id": "target", "role": "label", "availability": { "earliest": 0, "latest": 50 } } ],
                "operators": [],
                "models": [],
                "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["target"] } ]
            }"#,
        )
        .unwrap();
        assert!(StructuralDetector::detect_l7(&clean, None).is_empty());

        let positive: PipelineManifest = from_str(
            r#"{
                "schema_version": 1,
                "task": { "preset": "historical_replay", "comparison": "strict" },
                "sources": [ { "id": "target", "role": "label", "availability": { "earliest": 0, "latest": 200 } } ],
                "operators": [],
                "models": [],
                "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["target"] } ]
            }"#,
        )
        .unwrap();
        let findings = StructuralDetector::detect_l7(&positive, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L7" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l8_clean_and_positive() {
        let clean = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        assert!(StructuralDetector::detect_l8(&clean, None).is_empty());

        let positive = build_manifest(
            vec![("src1", Some(0), Some(200))],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(60),
                deployed: Some(Stamp::new(70)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l8(&positive, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L8" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn l10_clean_with_few_inputs() {
        let manifest = build_manifest(
            vec![
                ("a", Some(0), Some(50)),
                ("b", Some(0), Some(50)),
                ("c", Some(0), Some(50)),
            ],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Conditional,
                inputs: vec!["a".into(), "b".into(), "c".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        assert!(StructuralDetector::detect_l10(&manifest, None).is_empty());
    }

    #[test]
    fn l9_stub_returns_no_findings() {
        let manifest = manifest_with_vintage_feature();
        assert!(StructuralDetector::detect_l9(&manifest).is_empty());
    }

    #[test]
    fn run_checks_with_store_runs_l5() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 150,
            valid_interval: Interval::point(Stamp::new(100)),
            value: "revised".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::run_checks(&manifest, Some(&store));
        assert!(findings
            .iter()
            .any(|f| f.class == "L5" && f.verdict == Verdict::StructuralProof));
    }

    #[test]
    fn detector_new_and_default() {
        let _ = StructuralDetector::new();
        fn assert_default<T: Default>() {}
        assert_default::<StructuralDetector>();
    }

    #[test]
    fn l2_emits_at_most_one_finding_per_decision() {
        let manifest = build_manifest(
            vec![
                ("src1", Some(200), Some(300)),
                ("src2", Some(400), Some(500)),
            ],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into(), "src2".into()],
                fit_completion: Stamp::new(100),
                deployed: Some(Stamp::new(150)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l2(&manifest);
        assert_eq!(
            findings.len(),
            1,
            "expected exactly one L2, got {:?}",
            findings
        );
        assert_eq!(findings[0].class, "L2");
        assert_eq!(findings[0].verdict, Verdict::Violation);
        assert_eq!(findings[0].decision_id.as_deref(), Some("dec1"));
    }

    #[test]
    fn run_checks_deduplicates_identical_findings() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![],
            vec![
                DecisionDecl {
                    id: "dec1".into(),
                    time: Stamp::new(100),
                    feature_cutoff: Some(Stamp::new(100)),
                    features: vec!["ghost".into()],
                    model: None,
                },
                DecisionDecl {
                    id: "dec1".into(),
                    time: Stamp::new(100),
                    feature_cutoff: Some(Stamp::new(100)),
                    features: vec!["ghost".into()],
                    model: None,
                },
            ],
            CmpPolicy::Strict,
        );
        assert_eq!(StructuralDetector::detect_l3(&manifest, None).len(), 2);
        let all = StructuralDetector::run_checks(&manifest, None);
        let l3: Vec<_> = all.iter().filter(|f| f.class == "L3").collect();
        assert_eq!(l3.len(), 1, "expected one deduped L3, got {:?}", l3);
        assert_eq!(l3[0].verdict, Verdict::Indeterminate);

        let mut keys = HashSet::new();
        for f in &all {
            let key = (f.class.clone(), f.verdict, f.decision_id.clone());
            assert!(keys.insert(key), "duplicate finding in run_checks: {:?}", f);
        }
    }

    #[test]
    fn l2_model_trained_on_source_without_availability_is_not_safe() {
        let manifest = build_manifest(
            vec![("src1", None, None)],
            vec![],
            vec![tlb_manifest::ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(50),
                deployed: Some(Stamp::new(60)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l2(&manifest);
        assert!(
            findings.iter().any(|f| f.class == "L2"
                && f.verdict == Verdict::Violation
                && f.decision_id.as_deref() == Some("dec1")),
            "model trained on source without availability must be flagged by L2, got {:?}",
            findings
        );
    }

    #[test]
    fn l2_missing_model_is_indeterminate() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("missing".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l2(&manifest);
        assert_eq!(findings.len(), 1, "expected one L2, got {:?}", findings);
        assert_eq!(findings[0].class, "L2");
        assert_eq!(findings[0].verdict, Verdict::Indeterminate);
        assert_eq!(findings[0].decision_id.as_deref(), Some("dec1"));

        let all = StructuralDetector::run_checks(&manifest, None);
        assert!(all
            .iter()
            .any(|f| f.class == "L2" && f.verdict == Verdict::Indeterminate));
    }

    fn dedup_findings(findings: Vec<Finding>) -> Vec<Finding> {
        let mut seen: HashSet<(String, Verdict, Option<String>)> = HashSet::new();
        let mut out = Vec::new();
        for f in findings {
            let key = (f.class.clone(), f.verdict, f.decision_id.clone());
            if seen.insert(key) {
                out.push(f);
            }
        }
        out
    }

    #[test]
    fn run_checks_matches_public_detectors_on_rich_manifest() {
        let json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [
                { "id": "src_future", "availability": { "earliest": 0, "latest": 200 } },
                { "id": "src_past", "availability": { "earliest": 0, "latest": 50 } },
                { "id": "label_src", "role": "label", "availability": { "earliest": 0, "latest": 200 } },
                { "id": "series", "availability": { "earliest": 0, "latest": 50 } }
            ],
            "operators": [
                { "id": "op_label", "kind": "derive", "inputs": ["label_src"] },
                { "id": "op_cond", "kind": "conditional", "inputs": ["src_past", "src_future", "label_src", "series"] },
                { "id": "op_wide", "kind": "derive", "inputs": ["src_past", "src_future", "label_src", "series"] }
            ],
            "models": [
                { "id": "m1", "inputs": ["src_future"], "fit_completion": 50, "deployed": 150 }
            ],
            "decisions": [
                { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["src_future", "op_label", "series"], "model": "m1" },
                { "id": "dec2", "time": 100, "feature_cutoff": 100, "features": ["ghost"] }
            ],
            "vintages": [ { "id": "series", "path": "vintages" } ]
        }"#;
        let manifest: PipelineManifest = from_str(json).unwrap();

        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 150,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "late".into(),
        });
        store.add_chain("series".to_string(), chain);

        let mut raw = Vec::new();
        raw.extend(StructuralDetector::detect_l1(&manifest));
        raw.extend(StructuralDetector::detect_l2(&manifest));
        raw.extend(StructuralDetector::detect_l3(&manifest, Some(&store)));
        raw.extend(StructuralDetector::detect_l5(&manifest, Some(&store)));
        raw.extend(StructuralDetector::detect_l6(&manifest));
        raw.extend(StructuralDetector::detect_l7(&manifest, Some(&store)));
        raw.extend(StructuralDetector::detect_l8(&manifest, Some(&store)));
        raw.extend(StructuralDetector::detect_l10(&manifest, Some(&store)));
        raw.extend(StructuralDetector::detect_l9(&manifest));
        let expected = dedup_findings(raw);

        let actual = StructuralDetector::run_checks(&manifest, Some(&store));
        assert_eq!(actual, expected);

        for class in ["L1", "L2", "L3", "L5", "L6", "L7", "L8"] {
            assert!(
                actual.iter().any(|f| f.class == class),
                "rich manifest should emit {}, got {:?}",
                class,
                actual
            );
        }
        // L10 is not implemented; detect_l10 always returns no findings.
        assert!(StructuralDetector::detect_l10(&manifest, Some(&store)).is_empty());
        assert!(!actual.iter().any(|f| f.class == "L10"));
    }

    #[test]
    fn label_ids_propagates_through_long_operator_chain() {
        let mut manifest = build_manifest(
            vec![("target", Some(0), Some(50)), ("plain", Some(0), Some(50))],
            vec![],
            vec![],
            vec![],
            CmpPolicy::Strict,
        );
        manifest.sources[0].role = Some(tlb_manifest::SourceRole::Label);
        for i in 0..50 {
            let input = if i == 0 {
                "target".to_string()
            } else {
                format!("op_{}", i - 1)
            };
            manifest.operators.push(OperatorDecl {
                id: format!("op_{}", i),
                kind: OperatorKind::Derive,
                inputs: vec![input],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            });
        }
        manifest.operators.push(OperatorDecl {
            id: "op_indep".into(),
            kind: OperatorKind::Derive,
            inputs: vec!["plain".into()],
            max_delay_seconds: 0,
            closed_at: None,
            lateness: None,
            branches: None,
        });
        manifest.decisions = vec![
            DecisionDecl {
                id: "dec_label".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op_49".into()],
                model: None,
            },
            DecisionDecl {
                id: "dec_plain".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["op_indep".into()],
                model: None,
            },
        ];

        let labels = StructuralDetector::label_ids(&manifest);
        assert_eq!(labels.len(), 51);
        assert!(labels.contains("target"));
        assert!(labels.contains("op_49"));
        assert!(!labels.contains("op_indep"));

        let findings = StructuralDetector::detect_l6(&manifest);
        assert_eq!(findings.len(), 1, "unexpected findings: {:?}", findings);
        assert_eq!(findings[0].verdict, Verdict::Violation);
        assert_eq!(findings[0].decision_id.as_deref(), Some("dec_label"));
    }

    struct Lcg {
        state: u64,
    }

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.state = self
                .state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.state >> 33
        }

        fn range(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn pick_stamp(rng: &mut Lcg) -> i128 {
        match rng.range(4) {
            0 => 0,
            1 => 50,
            2 => 100,
            _ => 200,
        }
    }

    fn pick_opt_stamp(rng: &mut Lcg) -> Option<Stamp> {
        match rng.range(4) {
            0 => None,
            _ => Some(Stamp::new(pick_stamp(rng))),
        }
    }

    fn random_manifest(rng: &mut Lcg) -> PipelineManifest {
        let n_sources = 2 + rng.range(3) as usize;
        let mut available: Vec<String> = Vec::new();
        let mut sources = Vec::new();
        for i in 0..n_sources {
            let id = format!("s{}", i);
            sources.push(tlb_manifest::SourceDecl {
                id: id.clone(),
                role: if rng.range(4) == 0 {
                    Some(tlb_manifest::SourceRole::Label)
                } else {
                    None
                },
                value: None,
                availability: tlb_manifest::Availability {
                    earliest: pick_opt_stamp(rng),
                    latest: pick_opt_stamp(rng),
                },
            });
            available.push(id);
        }

        let kinds = [
            OperatorKind::Derive,
            OperatorKind::Window,
            OperatorKind::Conditional,
            OperatorKind::Fit,
            OperatorKind::Opaque,
            OperatorKind::Transform,
        ];
        let n_ops = rng.range(6) as usize;
        let mut operators = Vec::new();
        for i in 0..n_ops {
            let id = format!("op{}", i);
            let kind = kinds[rng.range(kinds.len() as u64) as usize];
            let input_count = if rng.range(3) == 0 {
                4
            } else {
                rng.range(3) as usize
            };
            let mut inputs = Vec::new();
            for _ in 0..input_count {
                if !available.is_empty() {
                    let idx = rng.range(available.len() as u64) as usize;
                    inputs.push(available[idx].clone());
                }
            }
            operators.push(OperatorDecl {
                id: id.clone(),
                kind,
                inputs,
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            });
            available.push(id);
        }

        let n_models = rng.range(3) as usize;
        let mut models = Vec::new();
        for i in 0..n_models {
            let input_count = rng.range(3) as usize;
            let mut inputs = Vec::new();
            for _ in 0..input_count {
                if !available.is_empty() {
                    let idx = rng.range(available.len() as u64) as usize;
                    inputs.push(available[idx].clone());
                }
            }
            models.push(tlb_manifest::ModelDecl {
                id: format!("m{}", i),
                inputs,
                fit_completion: Stamp::new(pick_stamp(rng)),
                deployed: match rng.range(3) {
                    0 => None,
                    _ => Some(Stamp::new(pick_stamp(rng))),
                },
            });
        }

        let n_decisions = 1 + rng.range(4) as usize;
        let mut decisions = Vec::new();
        for i in 0..n_decisions {
            let feature_count = rng.range(4) as usize;
            let mut features = Vec::new();
            for _ in 0..feature_count {
                if !available.is_empty() {
                    let idx = rng.range(available.len() as u64) as usize;
                    features.push(available[idx].clone());
                }
            }
            let model = if !models.is_empty() && rng.range(2) == 0 {
                let idx = rng.range(models.len() as u64) as usize;
                Some(models[idx].id.clone())
            } else if rng.range(10) == 0 {
                Some("ghost_model".to_string())
            } else {
                None
            };
            decisions.push(DecisionDecl {
                id: format!("d{}", i),
                time: Stamp::new(pick_stamp(rng)),
                feature_cutoff: match rng.range(2) {
                    0 => None,
                    _ => Some(Stamp::new(pick_stamp(rng))),
                },
                features,
                model,
            });
        }

        let vintages = if rng.range(2) == 0 {
            let count = 1 + rng.range(sources.len() as u64) as usize;
            Some(
                sources
                    .iter()
                    .take(count)
                    .map(|s| vintage_source(&s.id))
                    .collect(),
            )
        } else {
            None
        };

        PipelineManifest {
            schema_version: 1,
            task: tlb_manifest::TaskProfile {
                preset: tlb_manifest::Preset::HistoricalReplay,
                comparison: if rng.range(2) == 0 {
                    CmpPolicy::Strict
                } else {
                    CmpPolicy::Weak
                },
            },
            sources,
            operators,
            models,
            decisions,
            vintages,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        }
    }

    #[test]
    fn stress_run_checks_is_idempotent_unique_and_operator_order_independent() {
        let mut rng = Lcg {
            state: 0x5eed_1234_abcd_ef01,
        };
        for case in 0..100 {
            let manifest = random_manifest(&mut rng);
            let first = StructuralDetector::run_checks(&manifest, None);
            let second = StructuralDetector::run_checks(&manifest, None);
            assert_eq!(first, second, "case {} is not idempotent", case);

            let mut keys = HashSet::new();
            for f in &first {
                let key = (f.class.clone(), f.verdict, f.decision_id.clone());
                assert!(
                    keys.insert(key),
                    "case {} emitted duplicate finding: {:?}",
                    case,
                    f
                );
            }

            let mut reversed = manifest.clone();
            reversed.operators.reverse();
            let reversed_findings = StructuralDetector::run_checks(&reversed, None);
            assert_eq!(
                first, reversed_findings,
                "case {} depends on operator declaration order",
                case
            );
        }
    }

    #[test]
    fn stress_moderate_manifest_completes_with_unique_findings() {
        let mut manifest = build_manifest(
            vec![
                ("s0", Some(0), Some(50)),
                ("s1", Some(0), Some(50)),
                ("s2", Some(0), Some(50)),
                ("s3", Some(0), Some(50)),
            ],
            vec![],
            vec![],
            vec![],
            CmpPolicy::Strict,
        );
        for i in 0..100 {
            manifest.operators.push(OperatorDecl {
                id: format!("op_{:03}", i),
                kind: OperatorKind::Conditional,
                inputs: vec!["s0".into(), "s1".into(), "s2".into(), "s3".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            });
        }
        for i in 0..200 {
            manifest.decisions.push(DecisionDecl {
                id: format!("dec_{:03}", i),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![if i % 2 == 0 { "s0" } else { "ghost" }.to_string()],
                model: None,
            });
        }
        let findings = StructuralDetector::run_checks(&manifest, None);
        let mut keys = HashSet::new();
        for f in &findings {
            let key = (f.class.clone(), f.verdict, f.decision_id.clone());
            assert!(keys.insert(key), "duplicate finding: {:?}", f);
        }
        assert_eq!(findings.len(), 200, "unexpected findings: {:?}", findings);
    }

    // --- Expanded matrix / boundary tests ---

    fn dec(id: &str, time: i128, features: Vec<&str>) -> DecisionDecl {
        DecisionDecl {
            id: id.into(),
            time: Stamp::new(time),
            feature_cutoff: Some(Stamp::new(time)),
            features: features.into_iter().map(|s| s.to_string()).collect(),
            model: None,
        }
    }

    #[test]
    fn l1_weak_policy_allows_latest_equal_decision_time() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(100))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["src1"])],
            CmpPolicy::Weak,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "weak: latest==time is safe, got {:?}",
            findings
        );
    }

    #[test]
    fn l1_strict_policy_rejects_latest_equal_decision_time() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(100))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["src1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L1"),
            "strict: latest==time must leak"
        );
    }

    #[test]
    fn l1_source_latest_one_before_strict_passes() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(99))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["src1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "latest=99 < 100 strict passes: {:?}",
            findings
        );
    }

    #[test]
    fn l1_source_latest_one_after_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(101))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["src1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L1"));
    }

    #[test]
    fn feature_cutoff_equal_hi_is_allowed() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(50)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty(), "hi==cutoff passes: {:?}", findings);
    }

    #[test]
    fn feature_cutoff_below_hi_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(50))],
            vec![],
            vec![],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(49)),
                features: vec!["src1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class == "L1"),
            "hi>cutoff leaks: {:?}",
            findings
        );
    }

    #[test]
    fn l2_fit_completion_after_decision_leaks() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(150),
                deployed: Some(Stamp::new(160)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L2"));
    }

    #[test]
    fn l2_deployed_equal_fit_completion_is_allowed() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(40),
                deployed: Some(Stamp::new(40)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "deployed==fit_completion passes: {:?}",
            findings
        );
    }

    #[test]
    fn l2_model_missing_masquerading_as_feature_is_indeterminate() {
        let manifest = build_manifest(
            vec![],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec![],
                fit_completion: Stamp::new(40),
                deployed: Some(Stamp::new(60)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec!["m1".into()],
                model: None,
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.class != "L2"),
            "model as feature should not be treated as model: {:?}",
            findings
        );
    }

    #[test]
    fn l6_label_role_used_as_feature_leaks() {
        let manifest = build_manifest(
            vec![("target", Some(0), Some(50))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["target"])],
            CmpPolicy::Strict,
        );
        let mut manifest = manifest;
        manifest.sources[0].role = Some(tlb_manifest::SourceRole::Label);
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L6"));
    }

    #[test]
    fn l6_source_without_role_used_as_feature_is_clean() {
        let manifest = build_manifest(
            vec![("feat", Some(0), Some(50))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["feat"])],
            CmpPolicy::Strict,
        );
        // role stays None (source without label role) -> no L6 finding
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            !findings.iter().any(|f| f.class == "L6"),
            "no role means clean: {:?}",
            findings
        );
    }

    #[test]
    fn empty_manifest_is_clean() {
        let manifest = build_manifest(vec![], vec![], vec![], vec![], CmpPolicy::Strict);
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty());
    }

    #[test]
    fn decision_with_no_features_or_model_is_clean() {
        let manifest = build_manifest(
            vec![("src1", Some(0), Some(500))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec![])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "unused future source is not leakage: {:?}",
            findings
        );
    }

    #[test]
    fn l1_multiple_sources_only_future_one_leaks() {
        let manifest = build_manifest(
            vec![("past", Some(0), Some(50)), ("future", Some(0), Some(500))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["past", "future"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L1"));
    }

    #[test]
    fn l1_multiple_sources_all_past_is_clean() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50)), ("b", Some(0), Some(60))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["a", "b"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty());
    }

    #[test]
    fn verify_model_input_neg_inf_lo_is_available() {
        let mut intervals = HashMap::new();
        intervals.insert(
            "x".to_string(),
            Interval::Closed {
                lo: Ext::NegInf,
                hi: Ext::Finite(Stamp::new(10)),
            },
        );
        assert!(verify_model_input(&intervals, "x", 0));
    }

    #[test]
    fn verify_model_input_pos_inf_lo_is_not_available() {
        let mut intervals = HashMap::new();
        intervals.insert(
            "x".to_string(),
            Interval::Closed {
                lo: Ext::PosInf,
                hi: Ext::PosInf,
            },
        );
        assert!(!verify_model_input(&intervals, "x", 100));
    }

    #[test]
    fn verify_decision_time_deployed_none_fails() {
        assert!(!verify_decision_time(50, None, 100, CmpPolicy::Strict));
    }

    #[test]
    fn verify_decision_time_deployed_after_decision_fails() {
        assert!(!verify_decision_time(50, Some(150), 100, CmpPolicy::Strict));
    }

    #[test]
    fn verify_decision_time_weak_equal_fit_passes() {
        assert!(verify_decision_time(100, Some(100), 100, CmpPolicy::Weak));
    }

    #[test]
    fn verify_decision_time_strict_equal_fit_fails() {
        assert!(!verify_decision_time(
            100,
            Some(100),
            100,
            CmpPolicy::Strict
        ));
    }

    #[test]
    fn verify_feature_availability_without_cutoff_delegates() {
        let mut intervals = HashMap::new();
        intervals.insert(
            "x".to_string(),
            Interval::Closed {
                lo: Ext::Finite(Stamp::new(0)),
                hi: Ext::Finite(Stamp::new(50)),
            },
        );
        assert!(verify_feature_availability(
            &intervals,
            "x",
            100,
            None,
            CmpPolicy::Strict
        ));
        assert!(!verify_feature_availability(
            &intervals,
            "x",
            100,
            Some(40),
            CmpPolicy::Strict
        ));
    }

    #[test]
    fn l3_opaque_feature_is_indeterminate_not_violation() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Opaque,
                inputs: vec!["a".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![dec("dec1", 100, vec!["op1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate));
        assert!(!findings.iter().any(|f| f.verdict == Verdict::Violation));
    }

    #[test]
    fn conditional_operator_feature_is_l3_indeterminate() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Conditional,
                inputs: vec!["a".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![dec("dec1", 100, vec!["op1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L3"));
    }

    #[test]
    fn window_operator_feature_is_l3_indeterminate() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Window,
                inputs: vec!["a".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![dec("dec1", 100, vec!["op1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L3"));
    }

    #[test]
    fn derive_operator_over_future_source_leaks_l1() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(500))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["a".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![dec("dec1", 100, vec!["op1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L1"));
    }

    #[test]
    fn derive_over_past_source_is_clean() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["a".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![],
            vec![dec("dec1", 100, vec!["op1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.is_empty());
    }

    #[test]
    fn l7_label_role_with_future_availability_leaks() {
        let json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [ { "id": "target", "role": "label", "availability": { "earliest": 0, "latest": 150 } } ],
            "operators": [],
            "models": [],
            "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["target"] } ]
        }"#;
        let manifest: PipelineManifest = from_str(json).unwrap();
        let findings = StructuralDetector::detect_l7(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L7"));
    }

    #[test]
    fn l7_label_role_with_past_availability_is_clean() {
        let json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [ { "id": "target", "role": "label", "availability": { "earliest": 0, "latest": 50 } } ],
            "operators": [],
            "models": [],
            "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["target"] } ]
        }"#;
        let manifest: PipelineManifest = from_str(json).unwrap();
        let findings = StructuralDetector::detect_l7(&manifest, None);
        assert!(
            findings.is_empty(),
            "past label availability is clean: {:?}",
            findings
        );
    }

    #[test]
    fn l8_model_input_with_unknown_interval_is_indeterminate() {
        let manifest = build_manifest(
            vec![],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Opaque,
                inputs: vec![],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["op1".into()],
                fit_completion: Stamp::new(50),
                deployed: Some(Stamp::new(60)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l8(&manifest, None);
        assert!(findings
            .iter()
            .any(|f| f.class == "L8" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn l8_model_input_after_fit_completion_leaks() {
        let manifest = build_manifest(
            vec![("src1", Some(200), Some(300))],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(50),
                deployed: Some(Stamp::new(60)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::detect_l8(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L8"));
    }

    #[test]
    fn l5_vintage_with_missing_dataset_never_safe() {
        let manifest = manifest_with_vintage_feature();
        let findings = StructuralDetector::detect_l5(&manifest, None);
        assert!(findings.iter().any(|f| f.verdict == Verdict::Indeterminate));
        assert!(!findings.iter().any(|f| f.verdict == Verdict::CertifiedSafe));
    }

    #[test]
    fn l5_vintage_release_equal_deadline_is_clean() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 100,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(
            findings.is_empty(),
            "release==deadline is safe: {:?}",
            findings
        );
    }

    #[test]
    fn l5_vintage_release_before_deadline_is_clean() {
        let manifest = manifest_with_vintage_feature();
        let mut store = DatasetStore::new();
        let mut chain = tlb_core::VintageChain::new();
        chain.add(tlb_core::Vintage {
            release_time: 50,
            valid_interval: Interval::closed(
                Ext::Finite(Stamp::new(0)),
                Ext::Finite(Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        let findings = StructuralDetector::detect_l5(&manifest, Some(&store));
        assert!(
            findings.is_empty(),
            "release before deadline is safe: {:?}",
            findings
        );
    }

    #[test]
    fn run_checks_dedups_repeated_findings() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(500))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["a", "a"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        let mut seen = HashSet::new();
        for f in &findings {
            let key = (f.class.clone(), f.decision_id.clone());
            assert!(seen.insert(key), "duplicate finding: {:?}", f);
        }
    }

    #[test]
    fn l1_findings_are_attributed_to_the_right_decision() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(500)), ("b", Some(0), Some(50))],
            vec![],
            vec![],
            vec![
                dec("dec_ok", 100, vec!["b"]),
                dec("dec_bad", 100, vec!["a"]),
            ],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings
            .iter()
            .all(|f| f.decision_id.as_deref() != Some("dec_ok")));
        assert!(findings
            .iter()
            .any(|f| f.class == "L1" && f.decision_id.as_deref() == Some("dec_bad")));
    }

    #[test]
    fn source_with_none_availability_yields_indeterminate_not_crash() {
        // Source with no earliest/latest -> unknown interval, must not crash
        let manifest = build_manifest(
            vec![("src1", None, None)],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["src1"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.iter().any(|f| f.verdict == Verdict::Indeterminate),
            "got {:?}",
            findings
        );
    }

    #[test]
    fn model_with_multiple_inputs_one_future_leaks() {
        // "future" starts at 200 > fit_completion=50 -> L2 violation
        let manifest = build_manifest(
            vec![
                ("past", Some(0), Some(50)),
                ("future", Some(200), Some(300)),
            ],
            vec![],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["past".into(), "future".into()],
                fit_completion: Stamp::new(50),
                deployed: Some(Stamp::new(80)),
            }],
            vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(100),
                feature_cutoff: None,
                features: vec![],
                model: Some("m1".into()),
            }],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().any(|f| f.class == "L2"));
    }

    #[test]
    fn many_decisions_produce_findings_for_each_leaked_one() {
        let mut manifest = build_manifest(
            vec![("src", Some(0), Some(500))],
            vec![],
            vec![],
            vec![],
            CmpPolicy::Strict,
        );
        for i in 0..50 {
            manifest
                .decisions
                .push(dec(&format!("d{}", i), 100, vec!["src"]));
        }
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert_eq!(findings.iter().filter(|f| f.class == "L1").count(), 50);
    }

    #[test]
    fn l3_unresolved_feature_does_not_crash_with_many_operators() {
        let mut ops = Vec::new();
        for i in 0..50 {
            ops.push(OperatorDecl {
                id: format!("op{}", i),
                kind: OperatorKind::Opaque,
                inputs: vec![],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            });
        }
        let manifest = build_manifest(
            vec![("a", Some(0), Some(50))],
            ops,
            vec![],
            vec![dec("dec1", 100, vec!["op0", "op25", "op49"])],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(findings.iter().all(|f| f.class == "L3"));
    }

    #[test]
    fn clean_manifest_with_everything_in_past_has_no_findings() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(10)), ("b", Some(0), Some(20))],
            vec![OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["a".into(), "b".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            }],
            vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["a".into()],
                fit_completion: Stamp::new(30),
                deployed: Some(Stamp::new(40)),
            }],
            vec![
                dec("dec1", 100, vec!["op1"]),
                DecisionDecl {
                    id: "dec2".into(),
                    time: Stamp::new(100),
                    feature_cutoff: None,
                    features: vec![],
                    model: Some("m1".into()),
                },
            ],
            CmpPolicy::Strict,
        );
        let findings = StructuralDetector::run_checks(&manifest, None);
        assert!(
            findings.is_empty(),
            "fully past manifest is clean: {:?}",
            findings
        );
    }

    #[test]
    fn run_checks_is_deterministic_for_identical_manifest() {
        let manifest = build_manifest(
            vec![("a", Some(0), Some(500)), ("b", Some(0), Some(50))],
            vec![],
            vec![],
            vec![dec("dec1", 100, vec!["a", "b"])],
            CmpPolicy::Strict,
        );
        let first = StructuralDetector::run_checks(&manifest, None);
        let second = StructuralDetector::run_checks(&manifest, None);
        assert_eq!(first, second);
    }

    #[test]
    fn all_feature_checks_with_weak_policy_boundary_sweep() {
        for (latest, expected_leak) in [(99, false), (100, false), (101, true)] {
            let manifest = build_manifest(
                vec![("s", Some(0), Some(latest))],
                vec![],
                vec![],
                vec![dec("dec1", 100, vec!["s"])],
                CmpPolicy::Weak,
            );
            let findings = StructuralDetector::run_checks(&manifest, None);
            assert_eq!(
                findings.iter().any(|f| f.class == "L1"),
                expected_leak,
                "weak latest={}",
                latest
            );
        }
    }

    #[test]
    fn all_feature_checks_with_strict_policy_boundary_sweep() {
        for (latest, expected_leak) in [(99, false), (100, true), (101, true)] {
            let manifest = build_manifest(
                vec![("s", Some(0), Some(latest))],
                vec![],
                vec![],
                vec![dec("dec1", 100, vec!["s"])],
                CmpPolicy::Strict,
            );
            let findings = StructuralDetector::run_checks(&manifest, None);
            assert_eq!(
                findings.iter().any(|f| f.class == "L1"),
                expected_leak,
                "strict latest={}",
                latest
            );
        }
    }
}
