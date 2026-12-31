use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tlb_cli_l9_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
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
        fs::create_dir_all(&p).expect("failed to create out dir");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tlb-cli"))
        .args(args)
        .output()
        .expect("failed to execute tlb-cli")
}

fn make_manifest() -> String {
    r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "src1", "availability": { "earliest": 40, "latest": 40 } }
        ],
        "operators": [],
        "models": [
            { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 50 }
        ],
        "decisions": [
            { "id": "d1", "time": 100, "features": ["src1"], "model": "m1" }
        ]
    }"#
    .to_string()
}

fn make_protocol_log() -> String {
    r#"{"id":"fit1","kind":"model_fit","at":50,"subject":"m1"}
{"id":"deploy1","kind":"model_deploy","at":50,"subject":"m1"}
{"id":"dec1","kind":"decision","at":100,"subject":"d1"}"#
    .to_string()
}

fn make_gateway_log() -> String {
    r#"{"id":"g1","kind":"gateway","at":0,"subject":"g1"}"#
    .to_string()
}

#[test]
fn l9_no_audit_no_log() {
    let dir = TempDir::new("no_audit");
    let manifest_path = dir.file("manifest.json", &make_manifest());
    let out_dir = dir.out_dir();

    let output = run_cli(&[
        "audit",
        manifest_path.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
    ]);

    let code = output.status.code();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let output_text = format!("{}\n{}", stdout, stderr);

    assert_eq!(code, Some(0), "should exit with 0, output: {}", output_text);
    assert!(output_text.contains("L9: não analisada"), "should show 'L9: não analisada', output: {}", output_text);
}

#[test]
fn l9_require_protocol_no_log() {
    let dir = TempDir::new("require_protocol");
    let manifest_path = dir.file("manifest.json", &make_manifest());

    let output = run_cli(&[
        "audit",
        manifest_path.to_str().unwrap(),
        "--out",
        dir.out_dir().to_str().unwrap(),
        "--require-protocol",
    ]);

    let code = output.status.code();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let output_text = format!("{}\n{}", stdout, stderr);

    assert_eq!(code, Some(2), "should exit with 2, output: {}", output_text);
    assert!(output_text.contains("Finding L9: INDETERMINATE"), "should show Finding L9: INDETERMINATE, output: {}", output_text);
}

#[test]
fn l9_protocol_log_in_manifest() {
    let dir = TempDir::new("protocol_log_in_manifest");
    let manifest_path = dir.file("manifest.json", &make_manifest());
    let log_path = dir.file("protocol_log.jsonl", &make_protocol_log());
    fs::write(&log_path, &make_protocol_log()).unwrap();

    // Append protocol_log to manifest
    let manifest_content = fs::read_to_string(&manifest_path).unwrap();
    let mut manifest_value: serde_json::Value = serde_json::from_str(&manifest_content).unwrap();
    manifest_value["protocol_log"] = serde_json::json!({ "path": log_path.to_string_lossy() });
    let updated_manifest = serde_json::to_string_pretty(&manifest_value).unwrap();
    fs::write(&manifest_path, &updated_manifest).unwrap();

    let output = run_cli(&[
        "audit",
        manifest_path.to_str().unwrap(),
        "--out",
        dir.out_dir().to_str().unwrap(),
    ]);

    let code = output.status.code();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let output_text = format!("{}\n{}", stdout, stderr);

    assert_eq!(code, Some(0), "should exit with 0, output: {}", output_text);
    assert!(!output_text.contains("L9: não analisada"), "should not show 'L9: não analisada', output: {}", output_text);
    assert!(!output_text.contains("Finding L9"), "should not have L9 finding, output: {}", output_text);
}

#[test]
fn l9_gateway_only_not_audited() {
    let dir = TempDir::new("gateway_only");
    let manifest_path = dir.file("manifest.json", &make_manifest());
    let gateway_path = dir.file("gateway.jsonl", &make_gateway_log());

    let output = run_cli(&[
        "audit",
        manifest_path.to_str().unwrap(),
        "--out",
        dir.out_dir().to_str().unwrap(),
        "--gateway",
        gateway_path.to_str().unwrap(),
    ]);

    let code = output.status.code();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let output_text = format!("{}\n{}", stdout, stderr);

    assert_eq!(code, Some(0), "should exit with 0, output: {}", output_text);
    assert!(output_text.contains("L9: não analisada"), "should show 'L9: não analisada', output: {}", output_text);
    assert!(gateway_path.exists(), "gateway log should be created");
}