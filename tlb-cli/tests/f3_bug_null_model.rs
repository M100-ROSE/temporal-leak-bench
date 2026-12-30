use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn null_availability_model_is_flagged_l2_by_cli() {
    let base = std::env::temp_dir().join(format!("tlb_cli_f3_null_model_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let manifest_path: PathBuf = base.join("manifest.json");
    let out_dir: PathBuf = base.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    fs::write(
        &manifest_path,
        r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [ { "id": "src1", "availability": { "earliest": null, "latest": null } } ],
            "operators": [],
            "models": [ { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 60 } ],
            "decisions": [ { "id": "d1", "time": 100, "feature_cutoff": 100, "features": [], "model": "m1" } ]
        }"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_tlb-cli"))
        .arg("audit")
        .arg(&manifest_path)
        .arg("--out")
        .arg(&out_dir)
        .output()
        .expect("failed to execute tlb-cli");

    let code = output.status.code();
    let report_text = fs::read_to_string(out_dir.join("report.json")).unwrap_or_default();
    let report: serde_json::Value = serde_json::from_str(&report_text).unwrap_or_default();

    let findings = report["findings"].as_array().cloned().unwrap_or_default();
    let has_l2_for_d1 = findings
        .iter()
        .any(|f| f["class"] == "L2" && f["decision_id"] == "d1" && f["verdict"] == "Violation");
    let has_l8 = findings.iter().any(|f| f["class"] == "L8");

    let _ = fs::remove_dir_all(&base);

    assert_eq!(code, Some(2), "expected exit code 2, report: {}", report);
    assert!(
        has_l2_for_d1,
        "expected L2 Violation for d1 in report, got: {}",
        report
    );
    assert!(has_l8, "expected L8 finding in report, got: {}", report);
}
