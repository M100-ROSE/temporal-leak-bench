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

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("refpipes")
}

fn run_audit(manifest: &str, tag: &str) -> (Option<i32>, String) {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let manifest_path = Path::new(&manifest_dir).join(format!("cli_test_manifest_{}.json", tag));
    fs::write(&manifest_path, manifest).unwrap();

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
fn l9_no_audit_no_log() {
    let dir = TempDir::new("no_audit");
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "src1", "availability": { "earliest": 0, "latest": 100 } }
        ],
        "operators": [],
        "models": [
            { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 50 }
        ],
        "decisions": [
            { "id": "d1", "time": 100, "features": ["src1"], "model": "m1" }
        ]
    }"#;

    let (code, output) = run_audit(manifest, "no_audit");
    assert_eq!(code, Some(0), "should exit with 0");
    assert!(output.contains("L9: não analisada"), "should show 'L9: não analisada'");
}

#[test]
fn l9_require_protocol_no_log() {
    let dir = TempDir::new("require_protocol");
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "src1", "availability": { "earliest": 0, "latest": 100 } }
        ],
        "operators": [],
        "models": [
            { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 50 }
        ],
        "decisions": [
            { "id": "d1", "time": 100, "features": ["src1"], "model": "m1" }
        ]
    }"#;

    let (code, output) = run_audit(manifest, "require_protocol");
    assert_eq!(code, Some(2), "should exit with 2");
}

#[test]
fn l9_protocol_log_in_manifest() {
    let dir = TempDir::new("protocol_log_in_manifest");
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "src1", "availability": { "earliest": 0, "latest": 100 } }
        ],
        "operators": [],
        "models": [
            { "id": "m1", "inputs": ["src1"], "fit_completion": 50, "deployed": 50 }
        ],
        "decisions": [
            { "id": "d1", "time": 100, "features": ["src1"], "model": "m1" }
        ],
        "protocol_log": {
            "path": "protocol_l9_clean.jsonl"
        }
    }"#;

    let (code, output) = run_audit(manifest, "protocol_log_in_manifest");
    assert_eq!(code, Some(0), "should exit with 0");
    assert!(!output.contains("L9: não analisada"), "should not show 'L9: não analisada'");
    // L9 should be audited, so it should pass or fail based on findings, but NOT show the notice
    assert!(output.contains("Finding L9"), "L9 should be found in report");
}

#[test]
fn l9_gateway_only_not_audited() {
    let dir = TempDir::new("gateway_only");
    let manifest = r#"{
        "schema_version": 1,
        "task": { "preset": "historical_replay", "comparison": "strict" },
        "sources": [
            { "id": "src1", "availability": { "earliest": 0, "latest": 100 } }
        ],
        "operators": [],
        "models": [],
        "decisions": []
    }"#;

    let (code, output) = run_audit(manifest, "gateway_only");
    assert_eq!(code, Some(0), "should exit with 0");
    assert!(output.contains("L9: não analisada"), "should show 'L9: não analisada'");
}