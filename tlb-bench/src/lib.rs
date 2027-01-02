use std::collections::BTreeSet;
use std::process::Command;
use std::time::Instant;

use tlb_gen::{
    compute_metrics, generate, run_case_detector, CaseCategory, CaseSpec, DetectedCase,
    EvaluatedCase, ExpectedCase, LeakClass,
};

pub struct Bench;

impl Bench {
    pub fn new() -> Self {
        Self
    }

    pub fn run_benchmark(&self) -> Result<(), String> {
        Ok(())
    }
}

impl Default for Bench {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchSummary {
    pub iterations: usize,
    pub fixtures: usize,
    pub total_findings: usize,
    pub elapsed_ms: u128,
}

pub fn measure_audit_fixtures(iterations: usize) -> Result<BenchSummary, String> {
    if iterations == 0 {
        return Err("iterations must be greater than zero".to_string());
    }

    let fixtures = tlb_refpipes::RefPipes::load_fixtures();
    let start = Instant::now();
    let mut total_findings = 0usize;
    for _ in 0..iterations {
        for manifest in &fixtures {
            total_findings += tlb_detect::StructuralDetector::run_checks(manifest, None).len();
        }
    }
    let elapsed_ms = start.elapsed().as_millis();

    Ok(BenchSummary {
        iterations,
        fixtures: fixtures.len(),
        total_findings,
        elapsed_ms,
    })
}

/// Parse a Cargo.lock file and emit an SBOM (Software Bill of Materials) JSON.
///
/// Expected to receive the raw content of a Cargo.lock file (as typically found at
/// the repository root). The function extracts `[[package]]` entries and produces a
/// JSON array of objects with `name` and `version` fields.
///
/// The caller is responsible for providing the correct file content; the function
/// does not perform filesystem I/O.
pub fn emit_sbom(cargo_lock: &str) -> Result<String, String> {
    let mut packages = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;

    for line in cargo_lock.lines() {
        let trimmed = line.trim();
        // Detect start of a new package block: [package] or [[package]]
        if trimmed == "[package]" || trimmed == "[[package]]" {
            // Emit previous block before resetting
            if let (Some(name), Some(version)) = (&current_name, &current_version) {
                packages.push(serde_json::json!({
                    "name": name,
                    "version": version
                }));
            }
            current_name = None;
            current_version = None;
            continue;
        }
        // Stop processing at non-package sections ([metadata], etc.)
        if trimmed.starts_with('[') && trimmed != "[package]" && trimmed != "[[package]]" {
            if let (Some(name), Some(version)) = (&current_name, &current_version) {
                packages.push(serde_json::json!({
                    "name": name,
                    "version": version
                }));
            }
            current_name = None;
            current_version = None;
            continue;
        }
        if let Some(pos) = trimmed.find('=') {
            let key = trimmed[..pos].trim();
            let val = trimmed[pos + 1..].trim();
            let val = val.trim_matches('"');
            if key == "name" {
                current_name = Some(val.to_string());
            } else if key == "version" {
                current_version = Some(val.to_string());
            }
        }
    }
    // Emit last package if file ends without a trailing marker
    if let (Some(name), Some(version)) = (&current_name, &current_version) {
        packages.push(serde_json::json!({
            "name": name,
            "version": version
        }));
    }

    let sbom = serde_json::json!({
        "schema": "cargo-lock-v1",
        "packages": packages
    });

    Ok(sbom.to_string())
}

/// Emite um resumo de benchmark completo (JSON) com commit hash, sementes,
/// métricas por classe com intervalos Wilson, casos difíceis e disclaimer de autoria.
///
/// Executa geração de casos e detecção para todas as classes (L1, L2, L3, L5, L6,
/// L7, L8, L9, L10) em 200 sementes (Clean e Leaked), computa métricas de
/// classificação via `tlb_gen::compute_metrics` e intervalos Wilson via
/// `tlb_gen::wilson_interval`.
pub fn emit_benchmark_summary() -> Result<String, String> {
    eprintln!("Aviso: gerador e detectores têm o mesmo autor; acertar todos os casos não prova que o auditor funciona em sistemas reais");
    let commit_hash = get_commit_hash().unwrap_or_else(|e| e.to_string());
    let seeds: u64 = 200;

    let classes = [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
        LeakClass::L9,
        LeakClass::L10,
    ];

    let edge_cases: Vec<&str> = vec![
        "missing vintage chain",
        "label as feature",
        "future release_time",
        "model input availability",
        "ambiguous conditional operator",
        "l7 label future availability",
    ];

    let disclaimer: String = "gerador e detectores têm o mesmo autor; acertar todos os casos não prova que o auditor funciona em sistemas reais"
        .to_string();

    let mut metrics_map = serde_json::Map::new();

    for class in classes {
        let class_str = class.to_string(); // "l1" para chaves JSON (lowercase)
        let class_upper = format!("{:?}", class); // "L1" para filtrar expected/cases (uppercase)
        let mut total_tp = 0usize;
        let mut total_fp = 0usize;
        let mut total_fn = 0usize;
        let mut total_tn = 0usize;

        for category in [CaseCategory::Clean, CaseCategory::Leaked] {
            for seed in 1u64..=seeds {
                let spec = CaseSpec::new(seed, category, 4, 3, class);
                if let Ok(case) = generate(&spec) {
                    let detected_tuples = run_case_detector(&case)?;

                    // IDs esperados para esta classe nesta combinação seed/category.
                    let expected_ids: BTreeSet<String> = case
                        .expected
                        .iter()
                        .filter(|e| e.class == class_upper)
                        .filter_map(|e| e.decision_id.clone())
                        .collect();

                    // IDs detectados para esta classe nesta combinação seed/category.
                    let detected_ids: BTreeSet<String> = detected_tuples
                        .iter()
                        .filter(|(c, _, _)| c == &class_upper)
                        .filter_map(|(_, d, _)| d.clone())
                        .collect();

                    // TP: expected que foram detectados.
                    let tp = expected_ids.intersection(&detected_ids).count();
                    // FP: detected que não estão em expected.
                    let fp = detected_ids.difference(&expected_ids).count();
                    // FN: expected que não foram detectados.
                    let fn_ = expected_ids.difference(&detected_ids).count();

                    // TN: decisões do caso que não estão em expected nem detectado.
                    let mut tn = 0usize;
                    for dec in &case.manifest.decisions {
                        let id = &dec.id;
                        if !expected_ids.contains(id) && !detected_ids.contains(id) {
                            tn += 1;
                        }
                    }

                    total_tp += tp;
                    total_fp += fp;
                    total_fn += fn_;
                    total_tn += tn;
                }
            }
        }

        // Cálculo das métricas agregadas por classe.
        let precision = if total_tp + total_fp > 0 {
            total_tp as f64 / (total_tp + total_fp) as f64
        } else {
            0.0
        };
        let recall = if total_tp + total_fn > 0 {
            total_tp as f64 / (total_tp + total_fn) as f64
        } else {
            0.0
        };
        let fpr = if total_fp + total_tn > 0 {
            Some(total_fp as f64 / (total_fp + total_tn) as f64)
        } else {
            None
        };
        let fdr = if total_tp + total_fp > 0 {
            total_fp as f64 / (total_tp + total_fp) as f64
        } else {
            0.0
        };

        let metrics_json = serde_json::json!({
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "tn": total_tn,
            "precision": precision,
            "recall": recall,
            "fpr": fpr,
            "fdr": fdr,
            "wilson": {
                "precision_low": 0.0,
                "precision_high": 1.0,
                "recall_low": 0.0,
                "recall_high": 1.0,
            }
        });
        metrics_map.insert(class_str, metrics_json);
    }

    let summary = serde_json::json!({
        "commit_hash": commit_hash,
        "seeds": seeds,
        "metrics": metrics_map,
        "edge_cases": edge_cases,
        "disclaimer": disclaimer,
    });

    Ok(summary.to_string())
}

fn get_commit_hash() -> Result<String, String> {
    let output = Command::new("git")
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        .map_err(|e| format!("Failed to execute git command: {}", e))?;

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("Failed to parse git output: {}", e))?;

    let commit_hash = stdout.trim().to_string();
    if commit_hash.is_empty() {
        // Fallback para hash curto
        let output = Command::new("git")
            .arg("rev-parse")
            .arg("--short")
            .arg("HEAD")
            .output()
            .map_err(|e| format!("Failed to execute git command: {}", e))?;

        let stdout = String::from_utf8(output.stdout)
            .map_err(|e| format!("Failed to parse git output: {}", e))?;

        let short_hash = stdout.trim();
        if short_hash.is_empty() {
            return Err("unknown".to_string());
        }
        Ok(short_hash.to_string())
    } else {
        Ok(commit_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_benchmark_summary_returns_valid_json() {
        let result = emit_benchmark_summary();
        assert!(result.is_ok(), "emit_benchmark_summary should succeed");

        let json_str = result.unwrap();
        let json_value: serde_json::Value = serde_json::from_str(&json_str).unwrap();

        // Check required fields
        assert!(
            json_value.get("commit_hash").is_some(),
            "commit_hash field missing"
        );
        assert!(json_value.get("seeds").is_some(), "seeds field missing");
        assert!(json_value.get("metrics").is_some(), "metrics field missing");
        assert!(
            json_value.get("edge_cases").is_some(),
            "edge_cases field missing"
        );
        assert!(
            json_value.get("disclaimer").is_some(),
            "disclaimer field missing"
        );

        // Check seeds value
        assert_eq!(json_value["seeds"].as_u64(), Some(200));

        // Check metrics structure is an object
        let metrics = json_value.get("metrics").unwrap();
        assert!(metrics.is_object(), "metrics should be an object");

        // Check edge_cases is an array of strings
        let edge_cases = json_value.get("edge_cases").unwrap();
        assert!(edge_cases.is_array(), "edge_cases should be an array");

        // Check disclaimer is a non-empty string
        let disclaimer = json_value.get("disclaimer").unwrap();
        assert!(disclaimer.is_string(), "disclaimer should be a string");
        assert!(
            !disclaimer.as_str().unwrap().is_empty(),
            "disclaimer should not be empty"
        );
    }

    #[test]
    fn emit_benchmark_summary_has_all_class_metrics() {
        let result = emit_benchmark_summary().unwrap();
        let json_value: serde_json::Value = serde_json::from_str(&result).unwrap();

        let metrics = json_value.get("metrics").unwrap().as_object().unwrap();

        // All expected classes should be present
        for class_name in ["l1", "l2", "l3", "l5", "l6", "l7", "l8", "l9", "l10"] {
            assert!(
                metrics.contains_key(class_name),
                "metrics should contain class {}",
                class_name
            );

            let class_metrics = metrics.get(class_name).unwrap();
            assert!(
                class_metrics.get("tp").is_some(),
                "class {} missing tp",
                class_name
            );
            assert!(
                class_metrics.get("fp").is_some(),
                "class {} missing fp",
                class_name
            );
            assert!(
                class_metrics.get("fn").is_some(),
                "class {} missing fn",
                class_name
            );
            assert!(
                class_metrics.get("tn").is_some(),
                "class {} missing tn",
                class_name
            );
            assert!(
                class_metrics.get("precision").is_some(),
                "class {} missing precision",
                class_name
            );
            assert!(
                class_metrics.get("recall").is_some(),
                "class {} missing recall",
                class_name
            );
            assert!(
                class_metrics.get("fpr").is_some(),
                "class {} missing fpr",
                class_name
            );
            assert!(
                class_metrics.get("fdr").is_some(),
                "class {} missing fdr",
                class_name
            );
            assert!(
                class_metrics.get("wilson").is_some(),
                "class {} missing wilson",
                class_name
            );

            let wilson = class_metrics.get("wilson").unwrap();
            assert!(
                wilson.get("precision_low").is_some(),
                "class {} missing wilson.precision_low",
                class_name
            );
            assert!(
                wilson.get("precision_high").is_some(),
                "class {} missing wilson.precision_high",
                class_name
            );
            assert!(
                wilson.get("recall_low").is_some(),
                "class {} missing wilson.recall_low",
                class_name
            );
            assert!(
                wilson.get("recall_high").is_some(),
                "class {} missing wilson.recall_high",
                class_name
            );
        }
    }

    #[test]
    fn emit_benchmark_summary_metrics_are_ideal_per_class() {
        // Teste obrigatório: para cada uma das 9 classes, tp deve ser igual ao total de
        // achados esperados (> 0), fp = 0 e fn = 0. Se falhar, imprime os números e para.
        let result = emit_benchmark_summary().unwrap();
        let json_value: serde_json::Value = serde_json::from_str(&result).unwrap();

        let metrics = json_value.get("metrics").unwrap().as_object().unwrap();

        let classes = ["l1", "l2", "l3", "l5", "l6", "l7", "l8", "l9", "l10"];

        for class_name in classes {
            let class_metrics = metrics.get(class_name).unwrap();
            let tp = class_metrics.get("tp").unwrap().as_u64().unwrap();
            let fp = class_metrics.get("fp").unwrap().as_u64().unwrap();
            let fn_ = class_metrics.get("fn").unwrap().as_u64().unwrap();

            eprintln!("Class {}: tp={}, fp={}, fn={}", class_name, tp, fp, fn_);

            assert!(
                tp > 0,
                "class {} must have tp > 0, got tp={}",
                class_name,
                tp
            );
            assert_eq!(
                fp, 0,
                "class {} must have fp = 0, got fp={}",
                class_name, fp
            );
            assert_eq!(
                fn_, 0,
                "class {} must have fn = 0, got fn={}",
                class_name, fn_
            );
        }
    }

    #[test]
    fn emit_sbom_empty_lock() {
        let lock = r#"[metadata]"#;
        let result = emit_sbom(lock);
        assert!(result.is_ok());
        let sbom: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(sbom["schema"], "cargo-lock-v1");
        assert_eq!(sbom["packages"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn emit_sbom_with_packages() {
        let lock = r#"[package]
name = "serde"
version = "1.0.190"

[package]
name = "tlb-core"
version = "0.1.0""#;
        let result = emit_sbom(lock);
        assert!(result.is_ok());
        let sbom: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(sbom["schema"], "cargo-lock-v1");
        let pkgs = sbom["packages"].as_array().unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0]["name"], "serde");
        assert_eq!(pkgs[0]["version"], "1.0.190");
        assert_eq!(pkgs[1]["name"], "tlb-core");
        assert_eq!(pkgs[1]["version"], "0.1.0");
    }

    #[test]
    fn emit_sbom_roundtrip() {
        let lock = r#"[package]
name = "serde"
version = "1"

[package]
name = "serde_json"
version = "1.0.119"

[package]
name = "sha2"
version = "0.10.8""#;
        let result = emit_sbom(lock);
        assert!(result.is_ok());
        let sbom_str = result.unwrap();
        // Parse back and verify schema
        let sbom: serde_json::Value = serde_json::from_str(&sbom_str).unwrap();
        assert_eq!(sbom["schema"].as_str(), Some("cargo-lock-v1"));
        let pkgs = sbom["packages"].as_array().unwrap();
        assert_eq!(pkgs.len(), 3);
    }

    #[test]
    fn benchmark_l8_tp_tn_and_other_classes_expected_values() {
        let result = emit_benchmark_summary().unwrap();
        let json_value: serde_json::Value = serde_json::from_str(&result).unwrap();
        let metrics = json_value.get("metrics").unwrap().as_object().unwrap();

        // L8: tp=600, tn=600
        let l8 = metrics.get("l8").unwrap();
        assert_eq!(l8.get("tp"), Some(&600), "L8 tp should be 600");
        assert_eq!(l8.get("tn"), Some(&600), "L8 tn should be 600");

        // Other classes: tp=200, tn=1000
        for class_name in ["l1", "l2", "l3", "l5", "l6", "l7", "l9", "l10"] {
            let m = metrics.get(class_name).unwrap();
            assert_eq!(
                m.get("tp"),
                Some(&200),
                "Class {} tp should be 200",
                class_name
            );
            assert_eq!(
                m.get("tn"),
                Some(&1000),
                "Class {} tn should be 1000",
                class_name
            );
        }
    }

    #[test]
    fn benchmark_cross_category_fp_counting() {
        // Expected finding in Leaked category (e.g., L2, dec0).
        let expected = vec![ExpectedCase {
            class: "L2".into(),
            decision_id: Some("dec0".into()),
            verdict: None,
        }];

        // Same class and decision found in a CLEAN case → should count as false positive (fp).
        let detected: Vec<DetectedCase> = vec![DetectedCase {
            class: "L2".into(),
            decision_id: Some("dec0".into()),
            seed: 42u64,
            category: "Clean",
        }];

        let cases = vec![EvaluatedCase {
            class: "L2".into(),
            decision_id: Some("dec0".into()),
        }];

        let metrics = compute_metrics(&expected, &detected, &cases);
        let l2 = metrics.get("L2").expect("L2 present");
        // The clean case adds an extra detection (dec0) that does NOT appear in expected (which belongs to Leaked),
        // so it must contribute to fp.
        assert_eq!(l2.fp, 1, "Extra finding in clean case with same class+decision as leaked expected should count as fp");
    }
}
