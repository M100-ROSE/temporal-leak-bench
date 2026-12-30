use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tlb_cli_e1_{}_{}_{}",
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

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("refpipes")
}

#[test]
fn canonical_read_of_source_without_value_exits_1_without_report() {
    let dir = TempDir::new("missing_value");
    let manifest = dir.file(
        "manifest.json",
        r#"{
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
        }"#,
    );
    let wasm = dir.file(
        "decide.wat",
        r#"(module
            (import "env" "read" (func $read (param i32) (result i64)))
            (func (export "decide") (result i32)
                (i32.wrap_i64 (call $read (i32.const 0)))))"#,
    );
    let out = dir.out_dir();

    let output = run_cli(&[
        "audit",
        manifest.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--wasm",
        wasm.to_str().unwrap(),
    ]);

    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Sandbox error"),
        "stderr should mention Sandbox error, got: {}",
        stderr
    );
    assert!(
        !out.join("report.json").exists(),
        "report.json must not be generated when a required value is missing"
    );
}

#[test]
fn unimplemented_operator_output_has_no_fail_only_not_verified() {
    for tag in ["l10_positive", "l3_ambiguous"] {
        let dir = TempDir::new(tag);
        let manifest = fixtures_dir().join(format!("{tag}.json"));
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
            "tag={tag} stdout: {} stderr: {}",
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("Not verified"),
            "tag={tag} should be reported as not verified, stdout: {stdout}"
        );
        assert!(
            !stdout.contains("FAIL"),
            "tag={tag} must not contain FAIL, stdout: {stdout}"
        );
        assert!(
            !stdout.contains("Finding L1"),
            "tag={tag} must not report L1 FAIL for an unresolved operator, stdout: {stdout}"
        );

        let report_text = fs::read_to_string(out.join("report.json")).unwrap();
        let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
        let findings = report["findings"].as_array().unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f["class"] == "L3" && f["verdict"] == "Indeterminate"),
            "tag={tag} expected L3 Indeterminate, got: {findings:?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f["verdict"] == "Violation" || f["verdict"] == "StructuralProof"),
            "tag={tag} must not contain Violation/StructuralProof, got: {findings:?}"
        );
    }
}

#[test]
fn experiments_normalizacao_has_six_prices_rule_empty_table_and_no_wat() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tlb-cli must live inside workspace");
    let exp = root.join("experiments").join("normalizacao");

    let manifest_text = fs::read_to_string(exp.join("manifest.json"))
        .expect("experiments/normalizacao/manifest.json must exist");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_text).expect("experiment manifest must be valid JSON");
    let sources = manifest["sources"]
        .as_array()
        .expect("experiment manifest must have sources");
    assert_eq!(sources.len(), 7, "expected seven prices");
    for source in sources {
        assert!(
            source["value"].as_i64().is_some(),
            "source must declare a price in cents as an integer: {source}"
        );
        assert!(
            source["availability"]["earliest"].as_i64().is_some()
                && source["availability"]["latest"].as_i64().is_some(),
            "source must declare its time in availability: {source}"
        );
    }

    let readme = fs::read_to_string(exp.join("README.md"))
        .expect("experiments/normalizacao/README.md must exist");
    assert!(
        readme.contains("comprar se z < -1 às 10h"),
        "README must state the rule"
    );
    let table_lines: Vec<&str> = readme
        .lines()
        .filter(|line| line.trim_start().starts_with('|'))
        .collect();
    assert_eq!(
        table_lines.len(),
        2,
        "table must contain only header and separator (empty table): {table_lines:?}"
    );

    let wat_files: Vec<_> = fs::read_dir(&exp)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("wat"))
        })
        .collect();
    assert!(
        wat_files.is_empty(),
        "experiment must not contain WAT modules: {wat_files:?}"
    );
}
