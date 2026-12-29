use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("refpipes")
}

fn fixture(name: &str) -> PathBuf {
    fixtures_dir().join(name)
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tlb_cli_err_{}_{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_args(args: &[String]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_tlb-cli"))
        .args(args)
        .output()
        .expect("failed to execute tlb-cli");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run_cli(manifest: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["audit".to_string(), manifest.to_string_lossy().to_string()];
    for arg in extra {
        args.push(arg.to_string());
    }
    run_args(&args)
}

#[test]
fn usage_errors_without_valid_audit_invocation() {
    let (code, _, stderr) = run_args(&[]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Usage"), "stderr: {}", stderr);

    let (code, _, stderr) = run_args(&["audit".to_string()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Usage"), "stderr: {}", stderr);

    let (code, _, stderr) = run_args(&["not-a-command".to_string(), "x".to_string()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("Usage"), "stderr: {}", stderr);
}

#[test]
fn unknown_argument_fails() {
    let manifest = fixture("clean_ok.json");
    let (code, _, stderr) = run_cli(&manifest, &["--bogus"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("unknown argument"), "stderr: {}", stderr);
}

#[test]
fn flags_missing_value_fail() {
    let manifest = fixture("clean_ok.json");
    for flag in ["--out", "--vintages", "--protocol-log"] {
        let (code, _, stderr) = run_cli(&manifest, &[flag]);
        assert_eq!(code, 1, "flag {} should fail without value", flag);
        assert!(
            stderr.contains("requires"),
            "flag {} stderr: {}",
            flag,
            stderr
        );
    }
}

#[test]
fn manifest_missing_or_invalid_json_fails() {
    let missing = std::env::temp_dir().join(format!(
        "tlb_cli_err_missing_manifest_{}_{}.json",
        "manifest_missing_or_invalid_json_fails",
        std::process::id()
    ));
    let _ = fs::remove_file(&missing);
    let (code, _, stderr) = run_cli(&missing, &[]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("Failed to load manifest"),
        "stderr: {}",
        stderr
    );
    let _ = fs::remove_file(&missing);

    let dir = temp_dir("bad_json");
    let bad = dir.join("bad.json");
    fs::write(&bad, "{ not valid json").unwrap();
    let (code, _, stderr) = run_cli(&bad, &[]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("Failed to load manifest"),
        "stderr: {}",
        stderr
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn manifest_failing_lineage_validation_fails() {
    let dir = temp_dir("lineage");
    let manifest = dir.join("invalid_lineage.json");
    fs::write(
        &manifest,
        r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [
                { "id": "dec1", "time": 100, "features": [], "model": "missing_model" }
            ]
        }"#,
    )
    .unwrap();
    let (code, _, stderr) = run_cli(&manifest, &[]);
    assert_eq!(code, 1);
    assert!(stderr.contains("validation failed"), "stderr: {}", stderr);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn manifest_without_decisions_fails() {
    let dir = temp_dir("no_decisions");
    let manifest = dir.join("empty.json");
    fs::write(
        &manifest,
        r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": []
        }"#,
    )
    .unwrap();
    let (code, _, stderr) = run_cli(&manifest, &[]);
    assert_eq!(code, 1);
    assert!(stderr.contains("no decisions"), "stderr: {}", stderr);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_protocol_log_file_fails() {
    let manifest = fixture("l9_clean.json");
    let missing_log = std::env::temp_dir().join(format!(
        "tlb_cli_err_missing_log_{}_{}.jsonl",
        "missing_protocol_log_file_fails",
        std::process::id()
    ));
    let _ = fs::remove_file(&missing_log);
    let out = temp_dir("missing_log_out");
    let out_str = out.to_string_lossy().into_owned();
    let missing_str = missing_log.to_string_lossy().into_owned();

    let (code, _, stderr) = run_cli(
        &manifest,
        &["--out", &out_str, "--protocol-log", &missing_str],
    );
    assert_eq!(code, 1);
    assert!(
        stderr.contains("Failed to load protocol log"),
        "stderr: {}",
        stderr
    );
    let _ = fs::remove_file(&missing_log);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn missing_out_directory_fails_to_save_report() {
    let manifest = fixture("clean_ok.json");
    let out = std::env::temp_dir()
        .join(format!("tlb_cli_err_no_out_{}", std::process::id()))
        .join("nested")
        .join("dir");
    let _ = fs::remove_dir_all(out.parent().unwrap().parent().unwrap());
    let out_str = out.to_string_lossy().into_owned();
    let (code, _, stderr) = run_cli(&manifest, &["--out", &out_str]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("Failed to save report"),
        "stderr: {}",
        stderr
    );
}

#[test]
fn missing_vintages_dir_leaves_chains_absent_and_exits_2() {
    let manifest = fixture("l5_vintage_clean.json");
    let out = temp_dir("missing_vintages");
    let out_str = out.to_string_lossy().into_owned();
    let missing_vintages = std::env::temp_dir().join(format!(
        "tlb_cli_err_no_vintages_dir_{}_{}",
        "missing_vintages_dir_leaves_chains_absent_and_exits_2",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&missing_vintages);
    let vintages_str = missing_vintages.to_string_lossy().into_owned();

    let (code, stdout, stderr) =
        run_cli(&manifest, &["--out", &out_str, "--vintages", &vintages_str]);
    assert_eq!(code, 2, "stderr: {} stdout: {}", stderr, stdout);
    assert!(stdout.contains("Not verified"), "stdout: {}", stdout);

    let report_text = fs::read_to_string(out.join("report.json")).unwrap();
    let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["class"] == "L5" && f["verdict"] == "Indeterminate"),
        "expected L5 Indeterminate, got {:?}",
        findings
    );
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&missing_vintages);
}

#[test]
fn corrupt_vintages_chain_file_fails() {
    let manifest = fixture("l5_vintage_clean.json");
    let dir = temp_dir("corrupt_vintages");
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    let bad_vintages = dir.join("bad_vintages");
    fs::create_dir_all(&bad_vintages).unwrap();
    fs::write(bad_vintages.join("chain_bad.json"), "not json").unwrap();

    let out_str = out.to_string_lossy().into_owned();
    let vintages_str = bad_vintages.to_string_lossy().into_owned();
    let (code, stdout, stderr) =
        run_cli(&manifest, &["--out", &out_str, "--vintages", &vintages_str]);
    assert_eq!(code, 1, "stdout: {} stderr: {}", stdout, stderr);
    assert!(
        stderr.contains("Failed to load vintages"),
        "stderr: {}",
        stderr
    );
    assert!(stderr.contains("chain_bad.json"), "stderr: {}", stderr);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn help_flags_exit_zero_and_print_usage() {
    for flag in ["--help", "-h"] {
        let (code, stdout, stderr) = run_args(&[flag.to_string()]);
        assert_eq!(code, 0, "flag {} stderr: {}", flag, stderr);
        assert!(stdout.contains("Usage"), "flag {} stdout: {}", flag, stdout);
    }
}

#[test]
fn version_flag_prints_crate_version() {
    let (code, stdout, stderr) = run_args(&["--version".to_string()]);
    assert_eq!(code, 0, "stderr: {}", stderr);
    assert!(stdout.contains("tlb-cli"), "stdout: {}", stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "stdout: {}",
        stdout
    );
}

#[test]
fn manifest_protocol_log_path_is_used_without_cli_flag() {
    let dir = temp_dir("manifest_log");
    let log_path = fixture("protocol_l9_clean.jsonl");
    let log_str = log_path.to_string_lossy().replace('\\', "/");

    let base = fs::read_to_string(fixture("l9_clean.json")).unwrap();
    let mut manifest_json: serde_json::Value = serde_json::from_str(&base).unwrap();
    manifest_json["protocol_log"]["path"] = serde_json::Value::String(log_str);
    let manifest_path = dir.join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string(&manifest_json).unwrap(),
    )
    .unwrap();

    let out = temp_dir("manifest_log_out");
    let out_str = out.to_string_lossy().into_owned();
    let (code, stdout, stderr) = run_cli(&manifest_path, &["--out", &out_str]);
    assert_eq!(code, 0, "stdout: {} stderr: {}", stdout, stderr);
    assert!(stdout.contains("PASS"), "stdout: {}", stdout);
    assert!(out.join("report.json").is_file());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn l3_positive_prints_finding_line_to_stdout() {
    let manifest = fixture("l3_positive.json");
    let out = temp_dir("finding_stdout");
    let out_str = out.to_string_lossy().into_owned();
    let (code, stdout, stderr) = run_cli(&manifest, &["--out", &out_str]);
    assert_eq!(code, 2, "stdout: {} stderr: {}", stdout, stderr);
    assert!(
        stdout.contains("Finding L3: FAIL (dec1)"),
        "stdout: {}",
        stdout
    );
    assert!(!stdout.contains("Finding L3: PASS"), "stdout: {}", stdout);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn clean_run_prints_no_finding_lines() {
    let manifest = fixture("clean_ok.json");
    let out = temp_dir("clean_stdout");
    let out_str = out.to_string_lossy().into_owned();
    let (code, stdout, stderr) = run_cli(&manifest, &["--out", &out_str]);
    assert_eq!(code, 0, "stdout: {} stderr: {}", stdout, stderr);
    assert!(!stdout.contains("Finding "), "stdout: {}", stdout);
    assert!(stdout.contains("PASS"), "stdout: {}", stdout);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn duplicate_flags_fail() {
    let manifest = fixture("clean_ok.json");
    let cases: [(&str, Vec<&str>, &str); 3] = [
        ("dup_out", vec!["--out", "a", "--out", "a"], "--out"),
        (
            "dup_vintages",
            vec!["--vintages", "x", "--vintages", "y"],
            "--vintages",
        ),
        (
            "dup_protocol_log",
            vec!["--protocol-log", "a", "--protocol-log", "b"],
            "--protocol-log",
        ),
    ];
    for (tag, extra, flag) in cases {
        let out = temp_dir(tag);
        let out_str = out.to_string_lossy().into_owned();
        let mut args: Vec<&str> = Vec::new();
        // Keep report output pointed at the temp dir where possible so no
        // artifacts are left in the crate directory.
        if flag == "--out" {
            args.extend_from_slice(&extra);
        } else {
            args.push("--out");
            args.push(&out_str);
            args.extend_from_slice(&extra);
        }
        let (code, _, stderr) = run_cli(&manifest, &args);
        assert_eq!(code, 1, "{} stderr: {}", flag, stderr);
        assert!(
            stderr.contains("duplicate argument"),
            "{} stderr: {}",
            flag,
            stderr
        );
        assert!(
            !out.join("report.json").exists(),
            "no report.json should be written for {}",
            flag
        );
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn empty_flag_values_fail() {
    let manifest = fixture("clean_ok.json");
    for flag in ["--out", "--vintages", "--protocol-log"] {
        let (code, _, stderr) = run_cli(&manifest, &[flag, ""]);
        assert_eq!(code, 1, "flag {} should reject empty value", flag);
        assert!(
            stderr.contains("non-empty"),
            "flag {} stderr: {}",
            flag,
            stderr
        );
    }
}

#[test]
fn l3_positive_saves_markdown_report() {
    let manifest = fixture("l3_positive.json");
    let out = temp_dir("report_md");
    let out_str = out.to_string_lossy().into_owned();
    let (code, stdout, stderr) = run_cli(&manifest, &["--out", &out_str]);
    assert_eq!(code, 2, "stdout: {} stderr: {}", stdout, stderr);
    let md_path = out.join("report.md");
    assert!(md_path.is_file(), "report.md should exist at {:?}", md_path);
    let md = fs::read_to_string(&md_path).unwrap();
    for expected in [
        "# Temporal Leak Bench Report",
        "Findings: ",
        "- L3",
        "(dec1)",
        "FAIL",
    ] {
        assert!(
            md.contains(expected),
            "report.md should contain '{}', got:\n{}",
            expected,
            md
        );
    }
    let _ = fs::remove_dir_all(&out);
}
