use tlb_manifest::PipelineManifest;
use tlb_sandbox::{Sandbox, SandboxError};

#[test]
fn canonical_read_of_allowed_source_without_value_is_execution_error_with_exit_1() {
    let json = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "a", "availability": { "earliest": 0, "latest": 50 } }
        ],
        "operators": [],
        "models": [],
        "decisions": [
            { "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["a"] }
        ]
    }"#;
    let manifest: PipelineManifest =
        serde_json::from_str(json).expect("manifest without value should parse");

    let wasm = r#"(module
        (import "env" "read" (func $read (param i32) (result i64)))
        (func (export "decide") (result i32)
            (i32.wrap_i64 (call $read (i32.const 0)))))"#;

    let err = Sandbox::new()
        .audit_manifest(&manifest, wasm)
        .expect_err("allowed source without value must not silently read as zero");
    assert!(matches!(err, SandboxError::Execution(_)), "got {:?}", err);
    assert_eq!(err.exit_code(), 1);
}
