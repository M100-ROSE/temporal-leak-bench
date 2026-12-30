use tlb_manifest::PipelineManifest;
use tlb_sandbox::{AccessStatus, Sandbox};

fn parse_manifest(json: &str) -> PipelineManifest {
    serde_json::from_str(json).expect("manifest with source `value` should parse")
}

#[test]
fn allowed_sources_expose_their_declared_values() {
    let json = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "a", "value": 10, "availability": { "earliest": 0, "latest": 50 } },
            { "id": "b", "value": 20, "availability": { "earliest": 0, "latest": 50 } }
        ],
        "operators": [],
        "models": [],
        "decisions": [
            { "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["a", "b"] }
        ]
    }"#;
    let manifest = parse_manifest(json);

    let wasm = r#"(module
        (import "env" "read" (func $read (param i32) (result i64)))
        (func (export "decide") (result i32)
            (i32.wrap_i64
                (i64.add
                    (call $read (i32.const 0))
                    (call $read (i32.const 1))))))"#;

    let sandbox = Sandbox::new();
    let report = sandbox
        .audit_manifest(&manifest, wasm)
        .expect("audit should succeed");
    assert_eq!(report.exit_code(), 0, "report: {:?}", report);
    assert_eq!(report.decisions[0].value, 30, "report: {:?}", report);
}

#[test]
fn refused_read_returns_i64_min_sentinel_distinct_from_value_zero() {
    let json = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "allowed", "value": 0, "availability": { "earliest": 0, "latest": 50 } },
            { "id": "future", "value": 7, "availability": { "earliest": 0, "latest": 200 } }
        ],
        "operators": [],
        "models": [],
        "decisions": [
            { "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["allowed", "future"] }
        ]
    }"#;
    let manifest = parse_manifest(json);

    let wasm = r#"(module
        (import "env" "read" (func $read (param i32) (result i64)))
        (func (export "decide") (result i32)
            (local $a i64)
            (local $b i64)
            (local.set $a (call $read (i32.const 0)))
            (local.set $b (call $read (i32.const 1)))
            (if (result i32)
                (i32.and
                    (i64.eq (local.get $a) (i64.const 0))
                    (i64.eq (local.get $b) (i64.const -9223372036854775808)))
                (then (i32.const 1))
                (else (i32.const 0)))))"#;

    let sandbox = Sandbox::new();
    let report = sandbox
        .audit_manifest(&manifest, wasm)
        .expect("audit should succeed");
    assert_eq!(report.exit_code(), 2, "report: {:?}", report);
    let outcome = &report.decisions[0];
    assert_eq!(outcome.value, 1, "report: {:?}", report);
    assert_eq!(outcome.accesses.len(), 2, "report: {:?}", report);
    assert_eq!(outcome.accesses[0].status, AccessStatus::Allowed);
    assert_eq!(outcome.accesses[1].status, AccessStatus::Unavailable);
}
