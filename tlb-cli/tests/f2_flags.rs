use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("refpipes")
}

fn run(manifest_name: &str, extra: &[String], tag: &str) -> (i32, serde_json::Value) {
    let manifest = fixtures_dir().join(manifest_name);
    let out_dir = std::env::temp_dir().join(format!("tlb_cli_f2_{}", tag));
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tlb-cli"));
    cmd.arg("audit").arg(&manifest).arg("--out").arg(&out_dir);
    for arg in extra {
        cmd.arg(arg);
    }
    let output = cmd.output().expect("failed to execute tlb-cli");
    let code = output.status.code().unwrap_or(-1);
    let report_text = fs::read_to_string(out_dir.join("report.json")).unwrap_or_default();
    let report: serde_json::Value = serde_json::from_str(&report_text)
        .unwrap_or_else(|_| serde_json::json!({ "findings": [] }));
    (code, report)
}

fn has_finding(report: &serde_json::Value, class: &str, verdict: &str) -> bool {
    report
        .get("findings")
        .and_then(|f| f.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|f| f["class"] == class && f["verdict"] == verdict)
        })
}

#[test]
fn f2_l3_fixtures() {
    let (code, report) = run("l3_clean.json", &[], "l3_clean");
    assert_eq!(code, 0, "l3_clean should PASS");
    assert!(report["findings"].as_array().unwrap().is_empty());

    let (code, report) = run("l3_positive.json", &[], "l3_positive");
    assert_eq!(code, 2, "l3_positive should fail");
    assert!(has_finding(&report, "L3", "Violation"));

    let (code, report) = run("l3_ambiguous.json", &[], "l3_ambiguous");
    assert_eq!(code, 2, "l3_ambiguous should be not-verified");
    assert!(has_finding(&report, "L3", "Indeterminate"));
}

#[test]
fn f2_l5_vintage_fixtures() {
    let vintages = fixtures_dir().join("vintages");
    let vintages_arg = vec![
        "--vintages".to_string(),
        vintages.to_string_lossy().to_string(),
    ];

    let (code, report) = run("l5_vintage_clean.json", &vintages_arg, "l5_clean");
    assert_eq!(code, 0, "l5_vintage_clean should PASS");
    assert!(report["findings"].as_array().unwrap().is_empty());

    let (code, report) = run("l5_vintage_positive.json", &vintages_arg, "l5_positive");
    assert_eq!(code, 2, "l5_vintage_positive should fail");
    assert!(has_finding(&report, "L5", "StructuralProof"));

    let (code, report) = run("l5_vintage_ambiguous.json", &vintages_arg, "l5_ambiguous");
    assert_eq!(code, 2, "l5_vintage_ambiguous should be not-verified");
    assert!(has_finding(&report, "L5", "Indeterminate"));
}

#[test]
fn f2_l7_fixtures() {
    let (code, _) = run("l7_clean.json", &[], "l7_clean");
    assert_eq!(code, 0, "l7_clean should PASS");

    let (code, report) = run("l7_positive.json", &[], "l7_positive");
    assert_eq!(code, 2, "l7_positive should fail");
    assert!(has_finding(&report, "L7", "Violation"));

    let (code, report) = run("l7_ambiguous.json", &[], "l7_ambiguous");
    assert_eq!(code, 2, "l7_ambiguous should be not-verified");
    assert!(has_finding(&report, "L7", "Indeterminate"));
}

#[test]
fn f2_l8_fixtures() {
    let (code, _) = run("l8_clean.json", &[], "l8_clean");
    assert_eq!(code, 0, "l8_clean should PASS");

    let (code, report) = run("l8_positive.json", &[], "l8_positive");
    assert_eq!(code, 2, "l8_positive should fail");
    assert!(has_finding(&report, "L8", "Violation"));

    let (code, report) = run("l8_ambiguous.json", &[], "l8_ambiguous");
    assert_eq!(code, 2, "l8_ambiguous should be not-verified");
    assert!(has_finding(&report, "L8", "Indeterminate"));
}

#[test]
fn f2_l9_protocol_log_fixtures() {
    let log_clean = fixtures_dir().join("protocol_l9_clean.jsonl");
    let (code, _) = run(
        "l9_clean.json",
        &[
            "--protocol-log".to_string(),
            log_clean.to_string_lossy().to_string(),
        ],
        "l9_clean",
    );
    assert_eq!(code, 0, "l9_clean should PASS");

    let log_positive = fixtures_dir().join("protocol_l9_positive.jsonl");
    let (code, report) = run(
        "l9_positive.json",
        &[
            "--protocol-log".to_string(),
            log_positive.to_string_lossy().to_string(),
        ],
        "l9_positive",
    );
    assert_eq!(code, 2, "l9_positive should fail");
    assert!(has_finding(&report, "L9", "Violation"));

    let log_ambiguous = fixtures_dir().join("protocol_l9_ambiguous.jsonl");
    let (code, report) = run(
        "l9_ambiguous.json",
        &[
            "--protocol-log".to_string(),
            log_ambiguous.to_string_lossy().to_string(),
        ],
        "l9_ambiguous",
    );
    assert_eq!(code, 2, "l9_ambiguous should be not-verified");
    assert!(has_finding(&report, "L9", "Indeterminate"));
}

#[test]
fn f2_l10_fixtures() {
    // L10 is not implemented: no L10 finding is ever emitted. The fixtures
    // exercise the existing L3 semantics for non-derive/unknown intervals.
    let (code, report) = run("l10_clean.json", &[], "l10_clean");
    assert_eq!(code, 0, "l10_clean should PASS");
    assert!(!has_finding(&report, "L10", "Violation"));
    assert!(!has_finding(&report, "L10", "Indeterminate"));

    let (code, report) = run("l10_positive.json", &[], "l10_positive");
    assert_eq!(code, 2, "l10_positive should fail");
    assert!(has_finding(&report, "L3", "Indeterminate"));
    assert!(!has_finding(&report, "L10", "Violation"));
    assert!(!has_finding(&report, "L10", "Indeterminate"));

    let (code, report) = run("l10_ambiguous.json", &[], "l10_ambiguous");
    assert_eq!(code, 2, "l10_ambiguous should be not-verified");
    assert!(has_finding(&report, "L3", "Indeterminate"));
    assert!(!has_finding(&report, "L10", "Violation"));
    assert!(!has_finding(&report, "L10", "Indeterminate"));
}
