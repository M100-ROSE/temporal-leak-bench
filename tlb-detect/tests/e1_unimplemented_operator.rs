use tlb_core::Verdict;
use tlb_detect::StructuralDetector;
use tlb_manifest::PipelineManifest;

fn manifest_for(kind: &str, indirect: bool) -> PipelineManifest {
    let derived_operator = if indirect {
        r#", { "id": "op2", "kind": "derive", "inputs": ["op1"] }"#
    } else {
        ""
    };
    let feature = if indirect { "op2" } else { "op1" };
    let json = format!(
        r#"{{
            "schema_version": 1,
            "task": {{ "preset": "historical_replay", "comparison": "strict" }},
            "sources": [
                {{ "id": "a", "availability": {{ "earliest": 0, "latest": 50 }} }}
            ],
            "operators": [
                {{ "id": "op1", "kind": "{kind}", "inputs": ["a"] }}
                {derived_operator}
            ],
            "models": [],
            "decisions": [
                {{ "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["{feature}"] }}
            ]
        }}"#
    );
    serde_json::from_str(&json).expect("manifest should parse")
}

#[test]
fn unimplemented_operator_is_only_indeterminate_never_violation() {
    for kind in [
        "conditional",
        "fit",
        "window",
        "opaque",
        "transform",
        "stateful",
    ] {
        for indirect in [false, true] {
            let manifest = manifest_for(kind, indirect);
            let findings = StructuralDetector::run_checks(&manifest, None);
            assert!(
                !findings
                    .iter()
                    .any(|f| f.verdict == Verdict::Violation
                        || f.verdict == Verdict::StructuralProof),
                "kind={kind} indirect={indirect} must not FAIL: {findings:?}"
            );
            assert!(
                findings
                    .iter()
                    .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate),
                "kind={kind} indirect={indirect} must remain not verified: {findings:?}"
            );
        }
    }
}
