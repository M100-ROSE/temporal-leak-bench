use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const MANIFEST: &str = r#"{
    "schema_version": 1,
    "task": { "preset": "historical_replay", "comparison": "strict" },
    "sources": [
        { "id": "a", "availability": { "earliest": 0, "latest": 50 } },
        { "id": "b", "availability": { "earliest": 0, "latest": 50 } },
        { "id": "c", "availability": { "earliest": 0, "latest": 50 } },
        { "id": "d", "availability": { "earliest": 0, "latest": 50 } }
    ],
    "operators": [
        { "id": "op1", "kind": "derive", "inputs": ["a", "b", "c", "d"] }
    ],
    "models": [],
    "decisions": [
        { "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["op1"] }
    ]
}"#;

static NEXT_CASE: AtomicUsize = AtomicUsize::new(0);

struct RunResult {
    code: Option<i32>,
    report: serde_json::Value,
    stderr: String,
}

fn run_manifest(tag: &str, manifest: &str) -> RunResult {
    let case = NEXT_CASE.fetch_add(1, Ordering::SeqCst);
    let base: PathBuf = std::env::temp_dir().join(format!(
        "tlb_cli_f3_derive_many_{}_{}_{}",
        std::process::id(),
        tag,
        case
    ));
    let manifest_path: PathBuf = base.join("manifest.json");
    let out_dir: PathBuf = base.join("out");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&out_dir).expect("failed to create temp dirs");
    fs::write(&manifest_path, manifest).expect("failed to write manifest");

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
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    let _ = fs::remove_dir_all(&base);

    RunResult {
        code,
        report,
        stderr,
    }
}

fn has_finding(report: &serde_json::Value, class: &str, verdict: &str) -> bool {
    report["findings"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|f| f["class"] == class && f["verdict"] == verdict)
    })
}

fn derive_four_manifest(d_source_availability: &str) -> String {
    format!(
        r#"{{
            "schema_version": 1,
            "task": {{ "preset": "historical_replay", "comparison": "strict" }},
            "sources": [
                {{ "id": "a", "availability": {{ "earliest": 0, "latest": 50 }} }},
                {{ "id": "b", "availability": {{ "earliest": 0, "latest": 50 }} }},
                {{ "id": "c", "availability": {{ "earliest": 0, "latest": 50 }} }},
                {{ "id": "d", "availability": {d_source_availability} }}
            ],
            "operators": [
                {{ "id": "op1", "kind": "derive", "inputs": ["a", "b", "c", "d"] }}
            ],
            "models": [],
            "decisions": [
                {{ "id": "d1", "time": 100, "feature_cutoff": 100, "features": ["op1"] }}
            ]
        }}"#
    )
}

fn non_derive_manifest(kind: &str, inputs: usize, indirect: bool) -> String {
    let sources: Vec<String> = (0..inputs)
        .map(|i| {
            format!(r#"{{ "id": "s{i}", "availability": {{ "earliest": 0, "latest": 50 }} }}"#)
        })
        .collect();
    let input_ids: Vec<String> = (0..inputs).map(|i| format!(r#""s{i}""#)).collect();
    let mut operators = vec![format!(
        r#"{{ "id": "op1", "kind": "{kind}", "inputs": [{}] }}"#,
        input_ids.join(", ")
    )];
    let features = if indirect {
        operators.push(r#"{ "id": "op2", "kind": "derive", "inputs": ["op1"] }"#.to_string());
        r#"["op2"]"#
    } else {
        r#"["op1"]"#
    };
    format!(
        r#"{{
            "schema_version": 1,
            "task": {{ "preset": "historical_replay", "comparison": "strict" }},
            "sources": [{}],
            "operators": [{}],
            "models": [],
            "decisions": [
                {{ "id": "d1", "time": 100, "feature_cutoff": 100, "features": {features} }}
            ]
        }}"#,
        sources.join(", "),
        operators.join(", ")
    )
}

#[test]
fn derive_with_four_available_sources_exits_clean_without_l10() {
    let result = run_manifest("clean", MANIFEST);
    assert_eq!(
        result.code,
        Some(0),
        "expected clean exit 0, stderr: {}, report: {}",
        result.stderr,
        result.report
    );
    assert!(
        !has_finding(&result.report, "L10", "Violation")
            && !has_finding(&result.report, "L10", "Indeterminate"),
        "expected no L10 finding, report: {}",
        result.report
    );
}

#[test]
fn derive_with_four_sources_one_late_exits_2() {
    let manifest = derive_four_manifest(r#"{ "earliest": 0, "latest": 200 }"#);
    let result = run_manifest("late", &manifest);
    assert_eq!(
        result.code,
        Some(2),
        "expected exit 2, stderr: {}, report: {}",
        result.stderr,
        result.report
    );
    assert!(
        has_finding(&result.report, "L3", "Violation"),
        "expected L3 Violation, report: {}",
        result.report
    );
}

#[test]
fn derive_with_four_sources_one_without_availability_exits_2() {
    let manifest = derive_four_manifest(r#"{ "earliest": null, "latest": null }"#);
    let result = run_manifest("nodata", &manifest);
    assert_eq!(
        result.code,
        Some(2),
        "expected exit 2, stderr: {}, report: {}",
        result.stderr,
        result.report
    );
    assert!(
        has_finding(&result.report, "L3", "Indeterminate"),
        "expected L3 Indeterminate, report: {}",
        result.report
    );
}

#[test]
fn non_derive_operator_used_directly_or_indirectly_exits_2_with_l3_not_l10() {
    for kind in ["conditional", "fit", "window", "opaque"] {
        for inputs in [1usize, 10usize] {
            for indirect in [false, true] {
                let manifest = non_derive_manifest(kind, inputs, indirect);
                let result = run_manifest("non_derive", &manifest);
                assert_eq!(
                    result.code,
                    Some(2),
                    "kind={} inputs={} indirect={} expected exit 2, stderr: {}, report: {}",
                    kind,
                    inputs,
                    indirect,
                    result.stderr,
                    result.report
                );
                assert!(
                    has_finding(&result.report, "L3", "Indeterminate"),
                    "kind={} inputs={} indirect={} expected L3 Indeterminate, report: {}",
                    kind,
                    inputs,
                    indirect,
                    result.report
                );
                assert!(
                    !has_finding(&result.report, "L10", "Violation")
                        && !has_finding(&result.report, "L10", "Indeterminate"),
                    "kind={} inputs={} indirect={} unexpected L10 finding, report: {}",
                    kind,
                    inputs,
                    indirect,
                    result.report
                );
            }
        }
    }
}
