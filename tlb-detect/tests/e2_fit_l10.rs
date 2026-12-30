use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use tlb_core::{Ext, Finding, Interval, Verdict};
use tlb_dataset::evidence::{create_bundle, verify_bundle, EvidenceData, LookupDecl, LookupPolicy};
use tlb_dataset::DatasetStore;
use tlb_detect::StructuralDetector;
use tlb_lineage::Lineage;
use tlb_manifest::PipelineManifest;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "tlb_detect_e2_{}_{}_{}_{}",
            tag,
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn manifest(json: &str) -> PipelineManifest {
    let manifest: PipelineManifest =
        serde_json::from_str(json).expect("manifest should parse and be valid JSON");
    Lineage::validate(&manifest).expect("manifest should pass lineage validation");
    manifest
}

fn finite_hi(intervals: &HashMap<String, Interval>, id: &str) -> i128 {
    match intervals.get(id) {
        Some(Interval::Closed {
            hi: Ext::Finite(t), ..
        }) => t.0,
        other => panic!("expected finite closed interval for {id}, got {other:?}"),
    }
}

#[test]
fn fit_with_scope_and_closed_at_resolves_transform_chain() {
    let manifest = manifest(
        r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [
                { "id": "a", "availability": { "earliest": 0, "latest": 30 } },
                { "id": "b", "availability": { "earliest": 0, "latest": 40 } }
            ],
            "operators": [
                { "id": "fit1", "kind": "fit", "inputs": ["a"], "closed_at": 60 },
                { "id": "t1", "kind": "transform", "inputs": ["fit1", "b"] },
                { "id": "t2", "kind": "transform", "inputs": ["t1"] }
            ],
            "models": [],
            "decisions": [
                { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["t2"] }
            ]
        }"#,
    );

    let intervals = Lineage::compute_intervals(&manifest);
    assert!(
        intervals.contains_key("fit1::param"),
        "fit with non-empty scope must create synthetic parameter fit1::param: {intervals:?}"
    );
    assert_eq!(finite_hi(&intervals, "fit1::param"), 60);
    assert_eq!(finite_hi(&intervals, "t1"), 60);
    assert_eq!(finite_hi(&intervals, "t2"), 60);

    let findings = StructuralDetector::run_checks(&manifest, None);
    assert!(
        findings.is_empty(),
        "resolved fit/transform chain must produce no findings, got: {findings:?}"
    );
}

#[test]
fn fit_without_inputs_leaves_transform_unresolved_indeterminate() {
    let manifest = manifest(
        r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [
                { "id": "a", "availability": { "earliest": 0, "latest": 50 } }
            ],
            "operators": [
                { "id": "fit1", "kind": "fit", "inputs": [] },
                { "id": "t1", "kind": "transform", "inputs": ["fit1"] }
            ],
            "models": [],
            "decisions": [
                { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["t1"] }
            ]
        }"#,
    );

    let intervals = Lineage::compute_intervals(&manifest);
    assert!(
        matches!(intervals.get("t1"), None | Some(Interval::Unknown)),
        "fit without inputs must not resolve transform t1: {intervals:?}"
    );

    let findings = StructuralDetector::run_checks(&manifest, None);
    assert!(
        findings
            .iter()
            .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate),
        "expected L3 Indeterminate, got: {findings:?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.verdict == Verdict::Violation || f.verdict == Verdict::StructuralProof),
        "unresolved fit must not produce Violation/StructuralProof, got: {findings:?}"
    );
}

#[test]
fn fit_param_contaminated_by_late_data_yields_l1_violation() {
    let manifest = manifest(
        r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [
                { "id": "late", "availability": { "earliest": 0, "latest": 200 } }
            ],
            "operators": [
                { "id": "fit1", "kind": "fit", "inputs": ["late"], "closed_at": 100 },
                { "id": "t1", "kind": "transform", "inputs": ["fit1"] }
            ],
            "models": [],
            "decisions": [
                { "id": "dec1", "time": 300, "feature_cutoff": 300, "features": ["t1"] }
            ]
        }"#,
    );

    let findings = StructuralDetector::run_checks(&manifest, None);
    let expected = Finding {
        class: "L1".to_string(),
        verdict: Verdict::Violation,
        decision_id: Some("dec1".to_string()),
    };
    assert!(
        findings.contains(&expected),
        "late data contaminating fit parameter must yield L1 Violation, got: {findings:?}"
    );
}

fn evidence_for(policy: LookupPolicy, facts: &[(i128, &str)]) -> EvidenceData {
    let dir = TempDir::new("l10_ev");
    let json = format!(
        "[{}]",
        facts
            .iter()
            .map(|(release_time, value)| format!(
                r#"{{"release_time":{},"value":"{}"}}"#,
                release_time, value
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let files: Vec<(&str, &[u8])> = vec![("facts.json", json.as_bytes())];
    let lookups = vec![LookupDecl {
        id: "lk1".to_string(),
        feature: "ev".to_string(),
        policy,
        path: "facts.json".to_string(),
    }];
    let bundle_dir =
        create_bundle(&dir.path, &files, &lookups).expect("create_bundle must succeed");
    let bundle = verify_bundle(&bundle_dir).expect("verify_bundle must succeed");
    bundle.evidence
}

fn l10_manifest(feature: &str) -> PipelineManifest {
    let json = format!(
        r#"{{
            "schema_version": 1,
            "task": {{ "preset": "historical_replay", "comparison": "strict" }},
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [
                {{ "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["{feature}"] }}
            ]
        }}"#
    );
    serde_json::from_str(&json).expect("manifest should parse")
}

fn run_l10(policy: LookupPolicy, facts: &[(i128, &str)]) -> Vec<Finding> {
    let manifest = l10_manifest("ev");
    let evidence = evidence_for(policy, facts);
    let mut store = DatasetStore::new();
    store.set_evidence(evidence);
    assert!(
        !store.evidence().is_empty(),
        "store.evidence() must expose the installed evidence"
    );
    StructuralDetector::detect_l10(&manifest, Some(&store))
}

fn has_dec1(finding: &Finding, class: &str, verdict: Verdict) -> bool {
    finding.class == class
        && finding.verdict == verdict
        && finding.decision_id.as_deref() == Some("dec1")
}

#[test]
fn l10_strict_as_of_ignores_future_facts() {
    let findings = run_l10(LookupPolicy::StrictAsOf, &[(50, "past"), (200, "future")]);
    assert!(
        !findings.iter().any(|f| f.class == "L10"),
        "strict_as_of with a past fact must not emit L10, got: {findings:?}"
    );
}

#[test]
fn l10_strict_as_of_only_future_fact_is_indeterminate() {
    let findings = run_l10(LookupPolicy::StrictAsOf, &[(200, "future")]);
    assert!(
        findings
            .iter()
            .any(|f| has_dec1(f, "L10", Verdict::Indeterminate)),
        "strict_as_of with only future facts must emit L10 Indeterminate, got: {findings:?}"
    );
}

#[test]
fn l10_latest_wins_future_fact_is_violation() {
    let findings = run_l10(LookupPolicy::LatestWins, &[(50, "past"), (200, "future")]);
    assert!(
        findings
            .iter()
            .any(|f| has_dec1(f, "L10", Verdict::Violation)),
        "latest_wins with a future fact must emit L10 Violation, got: {findings:?}"
    );
}

#[test]
fn l10_latest_wins_all_facts_within_deadline_is_clean() {
    let findings = run_l10(LookupPolicy::LatestWins, &[(50, "past"), (100, "on_time")]);
    assert!(
        !findings.iter().any(|f| f.class == "L10"),
        "latest_wins with all facts <= deadline must not emit L10, got: {findings:?}"
    );
}

#[test]
fn l10_latest_wins_does_not_use_entry_count_as_heuristic() {
    let all_past: Vec<(i128, &str)> = (1i128..=100).map(|t| (t, "v")).collect();
    let findings = run_l10(LookupPolicy::LatestWins, &all_past);
    assert!(
        !findings.iter().any(|f| f.class == "L10"),
        "latest_wins with 100 past facts must not emit L10, got: {findings:?}"
    );

    let mut mostly_past: Vec<(i128, &str)> = (1i128..=99).map(|t| (t, "v")).collect();
    mostly_past.push((200, "future"));
    let findings = run_l10(LookupPolicy::LatestWins, &mostly_past);
    assert!(
        findings
            .iter()
            .any(|f| has_dec1(f, "L10", Verdict::Violation)),
        "latest_wins with 99 past + 1 future fact must emit L10 Violation, got: {findings:?}"
    );
}

#[test]
fn l10_strict_as_of_many_past_facts_is_clean() {
    let all_past: Vec<(i128, &str)> = (1i128..=100).map(|t| (t, "v")).collect();
    let findings = run_l10(LookupPolicy::StrictAsOf, &all_past);
    assert!(
        !findings.iter().any(|f| f.class == "L10"),
        "strict_as_of with 100 past facts must not emit L10, got: {findings:?}"
    );
}

#[test]
fn l10_ignores_features_without_declared_lookup() {
    let manifest = l10_manifest("other_feature");
    let evidence = evidence_for(LookupPolicy::LatestWins, &[(200, "future")]);
    let mut store = DatasetStore::new();
    store.set_evidence(evidence);
    let findings = StructuralDetector::detect_l10(&manifest, Some(&store));
    assert!(
        findings.is_empty(),
        "no lookup declared for feature must emit no L10, got: {findings:?}"
    );
}
