use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tlb_core::{Stamp, Verdict};
use tlb_detect::StructuralDetector;
use tlb_manifest::{Availability, CmpPolicy, DecisionDecl, OperatorDecl, OperatorKind, PipelineManifest, Preset, SourceDecl, TaskProfile};

const DECISION_TIME: i128 = 100;
const SOURCE_LATEST_PAST_BASE: i128 = 50;
const SOURCE_LATEST_PAST_VARIANCE: i128 = 30;
const SOURCE_LATEST_FUTURE: i128 = 150;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseCategory {
    Clean,
    Leaked,
    Ambiguous,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaseSpec {
    pub seed: u64,
    pub category: CaseCategory,
    pub sources: usize,
    pub decisions: usize,
}

impl CaseSpec {
    pub fn new(seed: u64, category: CaseCategory, sources: usize, decisions: usize) -> Self {
        Self {
            seed,
            category,
            sources: sources.max(1),
            decisions: decisions.max(1),
        }
    }
}

/// splitmix64: 64-bit pseudo-random number generator, determinística por semente.
fn next_u64(state: &mut u64) -> u64 {
    let mut z = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_35B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    *state = z;
    z ^ (z >> 31)
}

fn build_base() -> PipelineManifest {
    PipelineManifest {
        schema_version: 1,
        task: TaskProfile {
            preset: Preset::HistoricalReplay,
            comparison: CmpPolicy::Strict,
        },
        sources: Vec::new(),
        operators: Vec::new(),
        models: Vec::new(),
        decisions: Vec::new(),
        vintages: None,
        protocol_log: None,
        order_by: None,
        label_availability: None,
    }
}

pub fn generate(spec: &CaseSpec) -> PipelineManifest {
    let mut state = spec.seed;

    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    // Sources
    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    // Índice do "vazamento" escolhido de forma determinística pela semente.
    let leaked_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // Operador Conditional para o caso Ambiguous (garante L3 Indeterminate).
    let mut cond_op_id = None;
    if matches!(spec.category, CaseCategory::Ambiguous) {
        cond_op_id = Some(format!("op_amb_{}", spec.seed));
        manifest.operators.push(OperatorDecl {
            id: cond_op_id.clone().unwrap(),
            kind: OperatorKind::Conditional,
            inputs: if n_sources > 0 { vec!["s0".into()] } else { vec![] },
            max_delay_seconds: 0,
            closed_at: None,
            lateness: None,
            branches: None,
        });
    }

    for i in 0..n_decisions {
        let features: Vec<String> = match spec.category {
            CaseCategory::Leaked if i == 0 => {
                if n_sources > 0 {
                    vec![format!("s{}", leaked_idx)]
                } else {
                    vec![]
                }
            }
            CaseCategory::Ambiguous => {
                if let Some(ref op_id) = cond_op_id {
                    vec![op_id.clone()]
                } else {
                    vec![]
                }
            }
            _ => {
                if n_sources > 0 {
                    vec![format!(
                        "s{}",
                        next_u64(&mut state) % n_sources as u64
                    )]
                } else {
                    vec![]
                }
            }
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    // Fontes com disponibilidade dependente da semente (sempre no passado, bem antes da decisão).
    for source in manifest.sources.iter_mut() {
        let latest = SOURCE_LATEST_PAST_BASE + (next_u64(&mut state) % SOURCE_LATEST_PAST_VARIANCE as u64) as i128;
        source.availability.latest = Some(Stamp::new(latest));
    }

    // Para Leaked: torna uma fonte tardia (futuro) → violação L1 certa.
    if matches!(spec.category, CaseCategory::Leaked) && n_sources > 0 {
        manifest.sources[leaked_idx].availability.latest = Some(Stamp::new(SOURCE_LATEST_FUTURE));
    }

    manifest
}

#[derive(Clone, Debug)]
pub struct CommitReveal {
    pub commitment: String,
    pub spec_json: String,
}

pub fn commit_reveal(
    spec: &CaseSpec,
    generator_version: &str,
    metrics_json: &str,
    binary_sha256: Option<&str>,
) -> String {
    let spec_json = serde_json::to_string(spec).unwrap();
    let binary = binary_sha256.unwrap_or("");
    let payload = format!("{}\n{}\n{}\n{}\n", generator_version, spec_json, metrics_json, binary);
    let mut h = Sha256::new();
    h.update(payload.as_bytes());
    format!("{:x}", h.finalize())
}

pub fn verify_commit_reveal(
    commitment: &str,
    spec: &CaseSpec,
    generator_version: &str,
    metrics_json: &str,
    binary_sha256: Option<&str>,
) -> bool {
    commitment == commit_reveal(spec, generator_version, metrics_json, binary_sha256)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedCase {
    pub class: String,
    pub decision_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DetectedCase {
    pub class: String,
    pub decision_id: Option<String>,
}

/// Caso avaliado: universo de (class, decision_id) considerados na avaliação.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedCase {
    pub class: String,
    pub decision_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ClassMetrics {
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
    pub precision: f64,
    pub recall: f64,
    /// FPR = fp / (fp + tn). None quando não há negativos (fp + tn == 0).
    pub fpr: Option<f64>,
    /// False discovery rate = fp / (tp + fp).
    pub false_discovery_rate: f64,
    pub precision_interval: (f64, f64),
    pub recall_interval: (f64, f64),
}

pub fn wilson_interval(successes: usize, n: usize, z: f64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let p = successes as f64 / n as f64;
    let z2 = z * z;
    let denom = 1.0 + z2 / n as f64;
    let center = (p + z2 / (2.0 * n as f64)) / denom;
    let inside = (p * (1.0 - p) + z2 / (4.0 * n as f64)) / n as f64;
    let half = (z * inside.sqrt()) / denom;
    let lower = center - half;
    let upper = center + half;
    (lower.max(0.0).min(1.0), upper.max(0.0).min(1.0))
}

/// Calcula métricas de classificação por classe.
/// Recebe a lista de casos avaliados (`cases`) para determinar verdadeiros negativos.
pub fn compute_metrics(
    expected: &[ExpectedCase],
    detected: &[DetectedCase],
    cases: &[EvaluatedCase],
) -> BTreeMap<String, ClassMetrics> {
    let mut classes = BTreeSet::new();
    for e in expected {
        classes.insert(e.class.clone());
    }
    for d in detected {
        classes.insert(d.class.clone());
    }
    for c in cases {
        classes.insert(c.class.clone());
    }

    // Cada detecção casa com, no máximo, um expected (classe + decision_id).
    let mut matched_detected = vec![false; detected.len()];
    let mut matched_expected = vec![false; expected.len()];
    let mut tp_by_class = BTreeMap::new();
    let mut fp_by_class = BTreeMap::new();
    let mut fn_by_class = BTreeMap::new();

    for (ei, exp) in expected.iter().enumerate() {
        for (di, det) in detected.iter().enumerate() {
            if !matched_detected[di]
                && !matched_expected[ei]
                && exp.class == det.class
                && exp.decision_id == det.decision_id
            {
                matched_detected[di] = true;
                matched_expected[ei] = true;
                *tp_by_class.entry(exp.class.clone()).or_insert(0) += 1;
            }
        }
    }

    for (di, det) in detected.iter().enumerate() {
        if !matched_detected[di] {
            *fp_by_class.entry(det.class.clone()).or_insert(0) += 1;
        }
    }

    for (ei, exp) in expected.iter().enumerate() {
        if !matched_expected[ei] {
            *fn_by_class.entry(exp.class.clone()).or_insert(0) += 1;
        }
    }

    // Conjuntos para busca rápida de expected/detected (class, decision_id).
    let expected_keys: BTreeSet<(String, Option<String>)> = expected
        .iter()
        .map(|e| (e.class.clone(), e.decision_id.clone()))
        .collect();
    let detected_keys: BTreeSet<(String, Option<String>)> = detected
        .iter()
        .map(|d| (d.class.clone(), d.decision_id.clone()))
        .collect();

    // True negatives por classe: casos em `cases` sem achado esperado e sem achado detectado.
    let mut tn_by_class = BTreeMap::new();
    for case in cases {
        let key = (case.class.clone(), case.decision_id.clone());
        if !expected_keys.contains(&key) && !detected_keys.contains(&key) {
            *tn_by_class.entry(case.class.clone()).or_insert(0) += 1;
        }
    }

    let mut out = BTreeMap::new();
    for class in classes {
        let tp = *tp_by_class.get(&class).unwrap_or(&0);
        let fp = *fp_by_class.get(&class).unwrap_or(&0);
        let fn_ = *fn_by_class.get(&class).unwrap_or(&0);
        let tn = *tn_by_class.get(&class).unwrap_or(&0);

        let precision = if tp + fp > 0 {
            tp as f64 / (tp + fp) as f64
        } else {
            0.0
        };
        let recall = if tp + fn_ > 0 {
            tp as f64 / (tp + fn_) as f64
        } else {
            0.0
        };
        // FPR = fp / (fp + tn). None quando não há negativos (fp + tn == 0).
        let fpr = if fp + tn > 0 {
            Some(fp as f64 / (fp + tn) as f64)
        } else {
            None
        };
        // False discovery rate = fp / (tp + fp).
        let false_discovery_rate = if tp + fp > 0 {
            fp as f64 / (tp + fp) as f64
        } else {
            0.0
        };

        let precision_interval = wilson_interval(tp, tp + fp, 1.96);
        let recall_interval = wilson_interval(tp, tp + fn_, 1.96);

        out.insert(
            class,
            ClassMetrics {
                tp,
                fp,
                fn_,
                precision,
                recall,
                fpr,
                false_discovery_rate,
                precision_interval,
                recall_interval,
            },
        );
    }

    out
}

/// Executa o detetor estrutural e extrai (classe, decision_id, veredito) dos findings.
pub fn run_detector(manifest: &PipelineManifest) -> Vec<(String, Option<String>, Verdict)> {
    let findings = StructuralDetector::run_checks(manifest, None);
    findings
        .into_iter()
        .map(|f| (f.class, f.decision_id, f.verdict))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_deterministic_with_same_seed() {
        let spec = CaseSpec::new(42, CaseCategory::Clean, 4, 3);
        let m1 = generate(&spec);
        let m2 = generate(&spec);
        let j1 = serde_json::to_string(&m1).unwrap();
        let j2 = serde_json::to_string(&m2).unwrap();
        assert_eq!(j1, j2, "same seed must produce identical manifests");
    }

    #[test]
    fn different_seeds_produce_different_manifests() {
        let spec1 = CaseSpec::new(1, CaseCategory::Clean, 4, 3);
        let spec2 = CaseSpec::new(2, CaseCategory::Clean, 4, 3);
        let m1 = generate(&spec1);
        let m2 = generate(&spec2);
        let j1 = serde_json::to_string(&m1).unwrap();
        let j2 = serde_json::to_string(&m2).unwrap();
        assert_ne!(j1, j2, "different seeds should produce different manifests");
    }

    #[test]
    fn clean_case_produces_no_findings() {
        let spec = CaseSpec::new(123, CaseCategory::Clean, 4, 3);
        let manifest = generate(&spec);
        let findings = run_detector(&manifest);
        // Clean: todas as fontes disponíveis antes da decisão, política strict -> sem findings.
        assert!(
            findings.is_empty(),
            "clean case should have no findings, got: {:?}",
            findings
        );
    }

    #[test]
    fn leaked_case_produces_l1_violation() {
        let spec = CaseSpec::new(456, CaseCategory::Leaked, 4, 3);
        let manifest = generate(&spec);
        let findings = run_detector(&manifest);
        let has_l1 = findings.iter().any(|(c, _, v)| c == "L1" && *v == Verdict::Violation);
        assert!(has_l1, "leaked case should contain an L1 Violation, got: {:?}", findings);
    }

    #[test]
    fn ambiguous_case_produces_l3_indeterminate() {
        let spec = CaseSpec::new(789, CaseCategory::Ambiguous, 4, 3);
        let manifest = generate(&spec);
        let findings = run_detector(&manifest);
        let has_l3_indet = findings
            .iter()
            .any(|(c, _, v)| c == "L3" && *v == Verdict::Indeterminate);
        assert!(
            has_l3_indet,
            "ambiguous case should contain L3 Indeterminate, got: {:?}",
            findings
        );
    }

    #[test]
    fn commit_reveal_stable_and_verifies() {
        let spec = CaseSpec::new(111, CaseCategory::Clean, 2, 2);
        let metrics = r#"{"L1":{"tp":0,"fp":0,"fn":0}}"#;
        let c1 = commit_reveal(&spec, "test-gen-0.1", metrics, None);
        let c2 = commit_reveal(&spec, "test-gen-0.1", metrics, None);
        assert_eq!(c1, c2, "commitment must be stable");
        assert!(verify_commit_reveal(&c1, &spec, "test-gen-0.1", metrics, None));
        assert!(!verify_commit_reveal(&c1, &spec, "test-gen-0.1", "tampered", None));
    }

    #[test]
    fn metrics_perfect_case() {
        let expected = vec![ExpectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let detected = vec![DetectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let cases = vec![EvaluatedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 1);
        assert_eq!(l1.fp, 0);
        assert_eq!(l1.fn_, 0);
        assert!((l1.precision - 1.0).abs() < 1e-9);
        assert!((l1.recall - 1.0).abs() < 1e-9);
        assert!(l1.fpr.is_none(), "fpr should be None when no negatives");
        assert!((l1.false_discovery_rate - 0.0).abs() < 1e-9);
        // Wilson 1/1 -> upper=1, lower>0
        assert!(l1.recall_interval.0 > 0.0 && l1.recall_interval.1 <= 1.0);
    }

    #[test]
    fn metrics_miss_case() {
        let expected = vec![
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
        ];
        let detected = vec![DetectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let cases = vec![
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
        ];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 1);
        assert_eq!(l1.fp, 0);
        assert_eq!(l1.fn_, 1);
        assert!((l1.precision - 1.0).abs() < 1e-9);
        assert!((l1.recall - 0.5).abs() < 1e-9);
        assert!(l1.fpr.is_none(), "fpr should be None when fp+tn==0");
        assert!((l1.false_discovery_rate - 0.0).abs() < 1e-9);
    }

    #[test]
    fn metrics_fp_case() {
        let expected = vec![ExpectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let detected = vec![DetectedCase {
            class: "L1".into(),
            decision_id: Some("dec2".into()),
        }];
        let cases = vec![
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
        ];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 0);
        assert_eq!(l1.fp, 1);
        assert_eq!(l1.fn_, 1);
        assert!((l1.precision - 0.0).abs() < 1e-9);
        assert!((l1.recall - 0.0).abs() < 1e-9);
        assert!((l1.fpr.unwrap() - 1.0).abs() < 1e-9);
        assert!((l1.false_discovery_rate - 1.0).abs() < 1e-9);
    }

    #[test]
    fn metrics_two_rates_differ() {
        // expected: L1@dec1, L1@dec2
        // detected: L1@dec1, L1@dec2, L1@dec3 (FP)
        // cases: dec1..dec6 → tn = dec4, dec5, dec6 (3)
        // tp=2, fp=1, tn=3
        // fdr = fp/(tp+fp) = 1/3 ≈ 0.333
        // fpr = fp/(fp+tn) = 1/4 = 0.25
        let expected = vec![
            ExpectedCase { class: "L1".into(), decision_id: Some("dec1".into()) },
            ExpectedCase { class: "L1".into(), decision_id: Some("dec2".into()) },
        ];
        let detected = vec![
            DetectedCase { class: "L1".into(), decision_id: Some("dec1".into()) },
            DetectedCase { class: "L1".into(), decision_id: Some("dec2".into()) },
            DetectedCase { class: "L1".into(), decision_id: Some("dec3".into()) }, // FP
        ];
        let cases = vec![
            EvaluatedCase { class: "L1".into(), decision_id: Some("dec1".into()) },
            EvaluatedCase { class: "L1".into(), decision_id: Some("dec2".into()) },
            EvaluatedCase { class: "L1".into(), decision_id: Some("dec3".into()) },
            EvaluatedCase { class: "L1".into(), decision_id: Some("dec4".into()) },
            EvaluatedCase { class: "L1".into(), decision_id: Some("dec5".into()) },
            EvaluatedCase { class: "L1".into(), decision_id: Some("dec6".into()) },
        ];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 2);
        assert_eq!(l1.fp, 1);
        assert_eq!(l1.fn_, 0);
        assert_eq!(l1.fpr, Some(0.25));
        assert!((l1.false_discovery_rate - 1.0/3.0).abs() < 1e-9);
    }

    #[test]
    fn wilson_bounds() {
        // 0/1 -> lower=0, upper<1
        let (l, u) = wilson_interval(0, 1, 1.96);
        assert!((l - 0.0).abs() < 1e-9);
        assert!(u < 1.0 && u > 0.0);
        // 1/1 -> lower>0, upper=1
        let (l, u) = wilson_interval(1, 1, 1.96);
        assert!(l > 0.0 && l < 1.0);
        assert!((u - 1.0).abs() < 1e-9);
    }
}