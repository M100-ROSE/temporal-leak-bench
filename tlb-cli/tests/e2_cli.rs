use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use tlb_dataset::evidence::{create_bundle, LookupDecl, LookupPolicy};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "tlb_cli_e2_{}_{}_{}_{}",
            tag,
            std::process::id(),
            n,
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

fn build_bundle(dir: &TempDir, policy: LookupPolicy, facts_json: &str) -> PathBuf {
    let root = dir.path.join("bundle_root");
    fs::create_dir_all(&root).expect("create bundle root");
    let files: Vec<(&str, &[u8])> = vec![("facts.json", facts_json.as_bytes())];
    let lookups = vec![LookupDecl {
        id: "lk1".to_string(),
        feature: "ev".to_string(),
        policy,
        path: "facts.json".to_string(),
    }];
    create_bundle(&root, &files, &lookups).expect("create_bundle must succeed")
}

const L10_MANIFEST: &str = r#"{
    "schema_version": 1,
    "task": { "preset": "historical_replay", "comparison": "strict" },
    "sources": [
        { "id": "ev", "availability": { "earliest": 0, "latest": 50 } }
    ],
    "operators": [],
    "models": [],
    "decisions": [
        { "id": "dec1", "time": 100, "feature_cutoff": 100, "features": ["ev"] }
    ]
}"#;

const LATE_FIT_MANIFEST: &str = r#"{
    "schema_version": 1,
    "task": { "preset": "historical_replay", "comparison": "strict" },
    "sources": [
        { "id": "late", "availability": { "earliest": 0, "latest": 200 } }
    ],
    "operators": [
        { "id": "fit1", "kind": "fit", "inputs": ["late"], "closed_at": 100 },
        { "id": "t1", "kind": "transform", "inputs": ["fit1"] }
    ],
    "models": [],
    "decisions": [
        { "id": "dec1", "time": 300, "feature_cutoff": 300, "features": ["t1"] }
    ]
}"#;

#[test]
fn verify_evidence_valid_and_tampered_payload() {
    let dir = TempDir::new("verify_evidence");
    let bundle = build_bundle(
        &dir,
        LookupPolicy::StrictAsOf,
        r#"[{"release_time":50,"value":"a"}]"#,
    );

    let output = run_cli(&["verify-evidence", bundle.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("Evidence OK"),
        "stdout should contain 'Evidence OK', got: {stdout}"
    );

    // Tamper 1 byte of the payload.
    let facts_path = bundle.join("facts.json");
    let mut bytes = fs::read(&facts_path).expect("read facts.json");
    let pos = bytes
        .iter()
        .position(|b| *b == b'a')
        .expect("facts.json must contain 'a'");
    bytes[pos] = b'b';
    fs::write(&facts_path, &bytes).expect("write tampered facts.json");

    let output = run_cli(&["verify-evidence", bundle.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        stderr
    );
    assert!(
        stderr.contains("Evidence verification failed"),
        "stderr should contain 'Evidence verification failed', got: {stderr}"
    );
}

#[test]
fn audit_with_l10_violation_evidence_exits_2() {
    let dir = TempDir::new("audit_l10");
    let manifest = dir.file("manifest.json", L10_MANIFEST);
    let out = dir.out_dir();
    let bundle = build_bundle(
        &dir,
        LookupPolicy::LatestWins,
        r#"[{"release_time":50,"value":"past"},{"release_time":200,"value":"future"}]"#,
    );

    let output = run_cli(&[
        "audit",
        manifest.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--evidence",
        bundle.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stdout: {} stderr: {}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );

    let report_text =
        fs::read_to_string(out.join("report.json")).expect("report.json must be generated");
    let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
    let findings = report["findings"]
        .as_array()
        .expect("report must have findings array");
    assert!(
        findings
            .iter()
            .any(|f| f["class"] == "L10" && f["verdict"] == "Violation"),
        "report must contain L10 Violation, got: {findings:?}"
    );
}

#[test]
fn audit_with_invalid_evidence_exits_1_without_report() {
    let dir = TempDir::new("audit_bad_evidence");
    let manifest = dir.file("manifest.json", L10_MANIFEST);
    let out = dir.out_dir();
    let bundle = build_bundle(
        &dir,
        LookupPolicy::LatestWins,
        r#"[{"release_time":200,"value":"future"}]"#,
    );

    // Tamper 1 byte of the payload so verification fails.
    let facts_path = bundle.join("facts.json");
    let mut bytes = fs::read(&facts_path).expect("read facts.json");
    let pos = bytes
        .iter()
        .position(|b| *b == b'f')
        .expect("facts.json must contain 'f'");
    bytes[pos] = b'g';
    fs::write(&facts_path, &bytes).expect("write tampered facts.json");

    let output = run_cli(&[
        "audit",
        manifest.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--evidence",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !out.join("report.json").exists(),
        "report.json must not be created when evidence verification fails"
    );
}

#[test]
fn audit_late_fit_transform_exits_2_with_l1_violation() {
    let dir = TempDir::new("audit_late_fit");
    let manifest = dir.file("manifest.json", LATE_FIT_MANIFEST);
    let out = dir.out_dir();

    let output = run_cli(&[
        "audit",
        manifest.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stdout: {} stderr: {}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );

    let report_text =
        fs::read_to_string(out.join("report.json")).expect("report.json must be generated");
    let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
    let findings = report["findings"]
        .as_array()
        .expect("report must have findings array");
    assert!(
        findings
            .iter()
            .any(|f| f["class"] == "L1" && f["verdict"] == "Violation"),
        "report must contain L1 Violation, got: {findings:?}"
    );
}
