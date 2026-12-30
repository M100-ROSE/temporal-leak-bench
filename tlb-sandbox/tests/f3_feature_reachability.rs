use tlb_manifest::PipelineManifest;
use tlb_sandbox::{AccessStatus, Sandbox};

const WAT_READ_ZERO: &str = r#"(module
    (import "env" "read" (func $read (param i32) (result i32)))
    (func (export "decide") (result i32)
        (call $read (i32.const 0))))"#;

fn manifest_json(latest: i64) -> String {
    format!(
        r#"{{
            "schema_version": 1,
            "task": {{ "preset": "historical_replay", "comparison": "strict" }},
            "sources": [
                {{ "id": "src1", "availability": {{ "earliest": 0, "latest": {latest} }} }}
            ],
            "operators": [
                {{ "id": "op1", "kind": "derive", "inputs": ["src1"] }}
            ],
            "models": [],
            "decisions": [
                {{ "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["op1"] }}
            ]
        }}"#
    )
}

fn parse_manifest(json: &str) -> PipelineManifest {
    serde_json::from_str(json).expect("manifest should parse")
}

#[test]
fn feature_operator_grants_access_to_its_available_source() {
    let manifest = parse_manifest(&manifest_json(50));
    let sandbox = Sandbox::new();
    let report = sandbox
        .audit_manifest(&manifest, WAT_READ_ZERO)
        .expect("audit should succeed");
    let outcome = &report.decisions[0];
    assert_eq!(report.exit_code(), 0, "report: {:?}", report);
    assert_eq!(outcome.accesses.len(), 1);
    assert_eq!(
        outcome.accesses[0].status,
        AccessStatus::Allowed,
        "report: {:?}",
        report
    );
    assert_eq!(outcome.value, 1, "report: {:?}", report);
}

#[test]
fn feature_operator_with_unavailable_source_is_unavailable_not_undeclared() {
    let manifest = parse_manifest(&manifest_json(200));
    let sandbox = Sandbox::new();
    let report = sandbox
        .audit_manifest(&manifest, WAT_READ_ZERO)
        .expect("audit should succeed");
    let outcome = &report.decisions[0];
    assert_eq!(report.exit_code(), 2, "report: {:?}", report);
    assert_eq!(outcome.accesses.len(), 1);
    assert_eq!(
        outcome.accesses[0].status,
        AccessStatus::Unavailable,
        "report: {:?}",
        report
    );
}
