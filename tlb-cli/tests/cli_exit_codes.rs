use std::fs;
use std::path::Path;
use std::process::Command;

fn run_audit(manifest_json: &str, tag: &str) -> (Option<i32>, String) {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let manifest_path = Path::new(&manifest_dir).join(format!("cli_test_manifest_{}.json", tag));
    fs::write(&manifest_path, manifest_json).unwrap();

    let out_dir = format!("cli_test_out_{}", tag);
    let out_path = Path::new(&manifest_dir).join(&out_dir);
    let _ = fs::create_dir_all(&out_path);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tlb-cli"));
    cmd.arg("audit")
        .arg(&manifest_path)
        .arg("--out")
        .arg(&out_dir);
    let output = cmd.output().expect("failed to execute");
    let code = output.status.code();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (code, format!("{}\n{}", stdout, stderr))
}

#[test]
fn t1_no_decisions_exits_with_error() {
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [],
        "operators": [],
        "models": [],
        "decisions": []
    }"#;
    let (code, output) = run_audit(manifest, "t1");
    assert_eq!(
        code,
        Some(1),
        "expected exit code 1 for manifest without decisions, got {:?}",
        code
    );
    assert!(
        !output.contains("PASS"),
        "CLI must not print PASS. Output: {}",
        output
    );
}

#[test]
fn t2_model_fit_completion_over_source_leaks() {
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [ { "id": "src1", "availability": { "earliest": 60, "latest": 80 } } ],
        "operators": [],
        "models": [ { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 50 } ],
        "decisions": [ { "id": "d1", "time": 50, "features": [], "model": "m1" } ]
    }"#;
    let (code, _output) = run_audit(manifest, "t2");
    assert_eq!(
        code,
        Some(2),
        "expected exit code 2 for leak, got {:?}",
        code
    );
}

#[test]
fn t3_model_over_opaque_operator_not_verified() {
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [],
        "operators": [ { "id": "op1", "kind": "opaque", "inputs": [] } ],
        "models": [ { "id": "m1", "inputs": ["op1"], "fit_completion": 50, "deployed": 50 } ],
        "decisions": [ { "id": "d1", "time": 50, "features": [], "model": "m1" } ]
    }"#;
    let (code, _output) = run_audit(manifest, "t3");
    assert_eq!(
        code,
        Some(2),
        "expected exit code 2 for model over opaque operator, got {:?}",
        code
    );
}

#[test]
fn t4_model_over_source_without_data_leaks() {
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [ { "id": "src1", "availability": { "earliest": 200, "latest": 200 } } ],
        "operators": [],
        "models": [ { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 50 } ],
        "decisions": [ { "id": "d1", "time": 100, "features": [], "model": "m1" } ]
    }"#;
    let (code, _output) = run_audit(manifest, "t4");
    assert_eq!(
        code,
        Some(2),
        "expected exit code 2 for source without data, got {:?}",
        code
    );
}

#[test]
fn t5_weak_comparison_fit_completion_equal_to_decision_passes() {
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "weak" },
        "sources": [ { "id": "src1", "availability": { "earliest": 0, "latest": 100 } } ],
        "operators": [],
        "models": [ { "id": "m1", "inputs": ["src1"], "fit_completion": 100, "deployed": 100 } ],
        "decisions": [ { "id": "d1", "time": 100, "features": ["src1"], "model": "m1" } ]
    }"#;
    let (code, output) = run_audit(manifest, "t5");
    assert_eq!(
        code,
        Some(0),
        "expected exit code 0 for weak comparison pass, got {:?}",
        code
    );
    assert!(
        output.contains("PASS"),
        "expected PASS in output, got:\n{}",
        output
    );
}
