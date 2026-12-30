use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PASS_MANIFEST: &str = r#"{
    "schema_version": 1,
    "task": { "preset": "historical_replay", "comparison": "strict" },
    "sources": [ { "id": "src1", "availability": { "earliest": 0, "latest": 50 } } ],
    "operators": [],
    "models": [ { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 60 } ],
    "decisions": [ { "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["src1"], "model": "m1" } ]
}"#;

const FUTURE_MANIFEST: &str = r#"{
    "schema_version": 1,
    "task": { "preset": "historical_replay", "comparison": "strict" },
    "sources": [ { "id": "src1", "availability": { "earliest": 0, "latest": 200 } } ],
    "operators": [],
    "models": [],
    "decisions": [ { "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["src1"] } ]
}"#;

const WAT_READ_ZERO: &str = r#"(module
    (import "env" "read" (func $read (param i32) (result i32)))
    (func (export "decide") (result i32)
        (call $read (i32.const 0))))"#;

const WAT_IGNORE_REFUSAL: &str = r#"(module
    (import "env" "read" (func $read (param i32) (result i32)))
    (func (export "decide") (result i32)
        (drop (call $read (i32.const 0)))
        (i32.const 7)))"#;

const WAT_UNKNOWN_IMPORT: &str = r#"(module
    (import "env" "clock" (func $clock (result i64)))
    (func (export "decide") (result i32) (i32.const 0)))"#;

const WAT_INFINITE_LOOP: &str = r#"(module
    (func (export "decide") (result i32)
        (loop $l (br $l))
        (i32.const 0)))"#;

const WAT_EXPORT_RUN: &str = r#"(module
    (import "env" "read" (func $read (param i32) (result i32)))
    (func (export "run") (result i32)
        (call $read (i32.const 0))))"#;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("tlb_cli_f3_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, contents).expect("failed to write temp file");
        p
    }

    fn out_dir(&self) -> PathBuf {
        let p = self.path.join("out");
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("failed to create out dir");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tlb-cli"))
        .args(args)
        .output()
        .expect("failed to execute tlb-cli")
}

fn audit_args<'a>(manifest: &'a str, out_dir: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["audit", manifest, "--out", out_dir];
    args.extend_from_slice(extra);
    args
}

fn report_findings(out_dir: &Path) -> Vec<serde_json::Value> {
    let text = fs::read_to_string(out_dir.join("report.json")).unwrap_or_default();
    let report: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    report["findings"].as_array().cloned().unwrap_or_default()
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("refpipes")
}

fn has_wasm_finding_for(findings: &[serde_json::Value], decision_id: &str) -> bool {
    findings.iter().any(|f| {
        f["class"] == "WASM" && f["verdict"] == "Violation" && f["decision_id"] == decision_id
    })
}

fn has_wasm_finding(findings: &[serde_json::Value]) -> bool {
    has_wasm_finding_for(findings, "d1")
}

#[test]
fn pass_clean_manifest_with_read_allowed() {
    let dir = TempDir::new("pass");
    let manifest = dir.file("manifest.json", PASS_MANIFEST);
    let wasm = dir.file("decide.wat", WAT_READ_ZERO);
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(output.status.code(), Some(0), "stderr: {:?}", output);
    let findings = report_findings(&out);
    assert!(
        !findings.iter().any(|f| f["class"] == "WASM"),
        "unexpected WASM finding: {:?}",
        findings
    );
}

#[test]
fn leak_future_source_is_violation_with_exit_2() {
    let dir = TempDir::new("leak");
    let manifest = dir.file("manifest.json", FUTURE_MANIFEST);
    let wasm = dir.file("decide.wat", WAT_READ_ZERO);
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(output.status.code(), Some(2), "stderr: {:?}", output);
    let findings = report_findings(&out);
    assert!(
        has_wasm_finding(&findings),
        "expected WASM Violation for d1, got: {:?}",
        findings
    );
}

#[test]
fn ignored_refusal_still_reports_wasm_violation() {
    let dir = TempDir::new("ignore");
    let manifest = dir.file("manifest.json", FUTURE_MANIFEST);
    let wasm = dir.file("decide.wat", WAT_IGNORE_REFUSAL);
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(output.status.code(), Some(2), "stderr: {:?}", output);
    let findings = report_findings(&out);
    assert!(
        has_wasm_finding(&findings),
        "expected WASM Violation for d1, got: {:?}",
        findings
    );
}

#[test]
fn unknown_import_fails_with_exit_1() {
    let dir = TempDir::new("import");
    let manifest = dir.file("manifest.json", PASS_MANIFEST);
    let wasm = dir.file("decide.wat", WAT_UNKNOWN_IMPORT);
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Sandbox error"),
        "stderr should mention Sandbox error, got: {}",
        stderr
    );
    assert!(
        !out.join("report.json").exists(),
        "report.json must not be generated on sandbox error"
    );
}

#[test]
fn infinite_loop_is_stopped_by_fuel_and_exits_1() {
    let dir = TempDir::new("loop");
    let manifest = dir.file("manifest.json", PASS_MANIFEST);
    let wasm = dir.file("decide.wat", WAT_INFINITE_LOOP);
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Sandbox error"),
        "stderr should mention Sandbox error, got: {}",
        stderr
    );
}

#[test]
fn custom_wasm_function_flag_selects_export() {
    let dir = TempDir::new("function");
    let manifest = dir.file("manifest.json", PASS_MANIFEST);
    let wasm = dir.file("run.wat", WAT_EXPORT_RUN);
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap(), "--wasm-function", "run"],
    ));
    assert_eq!(output.status.code(), Some(0), "stderr: {:?}", output);

    // Without --wasm-function the default export is "decide", which does not exist.
    let out2 = dir.path.join("out2");
    fs::create_dir_all(&out2).unwrap();
    let output2 = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out2.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));
    assert_eq!(output2.status.code(), Some(1));
}

#[test]
fn invalid_wasm_flags_exit_1() {
    let dir = TempDir::new("flags");
    let manifest = dir.file("manifest.json", PASS_MANIFEST);
    let wasm = dir.file("decide.wat", WAT_READ_ZERO);
    let out = dir.out_dir();
    let manifest_s = manifest.to_str().unwrap();
    let out_s = out.to_str().unwrap();
    let wasm_s = wasm.to_str().unwrap();

    let cases: Vec<Vec<&str>> = vec![
        audit_args(manifest_s, out_s, &["--wasm"]),
        audit_args(manifest_s, out_s, &["--wasm", ""]),
        audit_args(manifest_s, out_s, &["--wasm", wasm_s, "--wasm", wasm_s]),
        audit_args(manifest_s, out_s, &["--wasm-function"]),
        audit_args(manifest_s, out_s, &["--wasm-function", "run"]),
        audit_args(manifest_s, out_s, &["--wasm", "does-not-exist-xyz.wasm"]),
    ];

    for args in cases {
        let output = run_cli(&args);
        assert_eq!(
            output.status.code(),
            Some(1),
            "expected exit 1 for args {:?}, stderr: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !output.stderr.is_empty(),
            "expected error message on stderr for args {:?}",
            args
        );
    }
}

#[test]
fn real_fixture_clean_manifest_read_source0_passes() {
    let dir = TempDir::new("fixture_pass");
    let manifest = fixtures_dir().join("clean_ok.json");
    let wasm = fixtures_dir().join("wasm_read_source0.wat");
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = report_findings(&out);
    assert!(
        !findings.iter().any(|f| f["class"] == "WASM"),
        "unexpected WASM finding: {:?}",
        findings
    );
}

#[test]
fn real_fixture_future_manifest_ignore_refusal_reports_dec1() {
    let dir = TempDir::new("fixture_leak");
    let manifest = fixtures_dir().join("l1_future.json");
    let wasm = fixtures_dir().join("wasm_ignore_refusal.wat");
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let findings = report_findings(&out);
    assert!(
        has_wasm_finding_for(&findings, "dec1"),
        "expected WASM Violation for dec1, got: {:?}",
        findings
    );
}

#[test]
fn invalid_wasm_file_fails_with_exit_1_without_report() {
    let dir = TempDir::new("invalid_wasm");
    let manifest = dir.file("manifest.json", PASS_MANIFEST);
    let wasm = dir.file("broken.wat", "not wasm");
    let out = dir.out_dir();

    let output = run_cli(&audit_args(
        manifest.to_str().unwrap(),
        out.to_str().unwrap(),
        &["--wasm", wasm.to_str().unwrap()],
    ));

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Sandbox error"),
        "stderr should mention Sandbox error, got: {}",
        stderr
    );
    assert!(
        !out.join("report.json").exists(),
        "report.json must not be generated on sandbox error"
    );
}
