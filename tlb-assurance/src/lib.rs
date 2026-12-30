use tlb_core::Verdict;
use tlb_detect::StructuralDetector;
use tlb_manifest::PipelineManifest;

#[derive(Clone, Debug)]
pub struct Assurance {
    pub coverage_percent: f64,
    pub verified: bool,
}

impl Assurance {
    pub fn new() -> Self {
        Self {
            coverage_percent: 0.0,
            verified: false,
        }
    }

    /// Retorna a porcentagem (0–100) de decisões do manifesto que têm pelo
    /// menos um finding dos detectores (cobertura de detecção). Retorna `0.0`
    /// quando não há decisões.
    pub fn compute_coverage(manifest: &PipelineManifest) -> f64 {
        Self::compute_coverage_with_store(manifest, None)
    }

    /// Igual a [`Assurance::compute_coverage`], usando o `dataset_store` para
    /// resolver os detectores que dependem de cadeias de vintages (ex.: L5).
    /// Retorna a porcentagem (0–100) de decisões com pelo menos um finding
    /// (cobertura de detecção), ou `0.0` quando não há decisões.
    pub fn compute_coverage_with_store(
        manifest: &PipelineManifest,
        dataset_store: Option<&tlb_dataset::DatasetStore>,
    ) -> f64 {
        let findings = StructuralDetector::run_checks(manifest, dataset_store);

        if manifest.decisions.is_empty() {
            return 0.0;
        }

        let total = manifest.decisions.len();
        let covered = manifest
            .decisions
            .iter()
            .filter(|decision| {
                findings
                    .iter()
                    .any(|f| f.decision_id.as_deref() == Some(decision.id.as_str()))
            })
            .count();

        (covered as f64 / total as f64) * 100.0
    }

    pub fn certify(manifest: &PipelineManifest) -> Result<String, String> {
        Self::certify_with_store(manifest, None)
    }

    pub fn certify_with_store(
        manifest: &PipelineManifest,
        dataset_store: Option<&tlb_dataset::DatasetStore>,
    ) -> Result<String, String> {
        if manifest.decisions.is_empty() {
            return Err("FAIL (no decisions)".to_string());
        }

        let findings = StructuralDetector::run_checks(manifest, dataset_store);

        if findings
            .iter()
            .any(|f| f.verdict == Verdict::Violation || f.verdict == Verdict::StructuralProof)
        {
            return Err("FAIL (violations found)".to_string());
        }

        if findings.iter().any(|f| f.verdict == Verdict::Indeterminate) {
            return Err("FAIL (indeterminate: not verified)".to_string());
        }

        Ok("PASS".to_string())
    }
}

impl Default for Assurance {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Stamp;
    use tlb_manifest::{
        Availability, CmpPolicy, DecisionDecl, OperatorDecl, OperatorKind, Preset, SourceDecl,
        TaskProfile, VintageSource,
    };

    fn base_manifest() -> tlb_manifest::PipelineManifest {
        tlb_manifest::PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: CmpPolicy::Strict,
            },
            sources: vec![],
            operators: vec![],
            models: vec![],
            decisions: vec![],
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        }
    }

    fn source(id: &str, earliest: Option<i128>, latest: Option<i128>) -> SourceDecl {
        SourceDecl {
            id: id.into(),
            role: None,
            value: None,
            availability: Availability {
                earliest: earliest.map(Stamp::new),
                latest: latest.map(Stamp::new),
            },
        }
    }

    fn decision(id: &str, time: i128, features: &[&str]) -> DecisionDecl {
        DecisionDecl {
            id: id.into(),
            time: Stamp::new(time),
            feature_cutoff: Some(Stamp::new(time)),
            features: features.iter().map(|s| s.to_string()).collect(),
            model: None,
        }
    }

    fn clean_manifest() -> tlb_manifest::PipelineManifest {
        let mut manifest = base_manifest();
        manifest.sources = vec![source("src1", Some(0), Some(50))];
        manifest.decisions = vec![decision("dec1", 100, &["src1"])];
        manifest
    }

    fn leaking_manifest() -> tlb_manifest::PipelineManifest {
        let mut manifest = base_manifest();
        manifest.sources = vec![source("src1", Some(0), Some(200))];
        manifest.decisions = vec![decision("dec1", 100, &["src1"])];
        manifest
    }

    #[test]
    fn bug6_manifest_without_decisions_must_not_pass() {
        let manifest = base_manifest();
        let result = Assurance::certify(&manifest);
        assert!(
            result.is_err(),
            "bug6: manifesto sem decisões não pode dar PASS"
        );
    }

    #[test]
    fn certify_clean_manifest_passes() {
        let result = Assurance::certify(&clean_manifest());
        assert_eq!(result, Ok("PASS".to_string()));
    }

    #[test]
    fn certify_violation_returns_err() {
        let result = Assurance::certify(&leaking_manifest());
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("violations"));
    }

    #[test]
    fn certify_indeterminate_returns_err() {
        let mut manifest = base_manifest();
        manifest.sources = vec![source("series", Some(0), Some(50))];
        manifest.decisions = vec![decision("dec1", 100, &["series"])];
        manifest.vintages = Some(vec![VintageSource {
            id: "series".into(),
            path: "vintages".into(),
            release_field: String::new(),
            valid_from_field: String::new(),
            valid_to_field: String::new(),
            value_field: String::new(),
        }]);
        let result = Assurance::certify(&manifest);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("indeterminate"));
    }

    #[test]
    fn certify_indeterminate_from_opaque_feature_does_not_pass() {
        let mut manifest = base_manifest();
        manifest.operators = vec![OperatorDecl {
            id: "op1".into(),
            kind: OperatorKind::Opaque,
            inputs: vec![],
            max_delay_seconds: 0,
            closed_at: None,
            lateness: None,
            branches: None,
        }];
        manifest.decisions = vec![decision("dec1", 100, &["op1"])];
        let result = Assurance::certify(&manifest);
        assert!(result.is_err());
    }

    #[test]
    fn coverage_zero_when_no_decisions() {
        assert_eq!(Assurance::compute_coverage(&base_manifest()), 0.0);
    }

    #[test]
    fn coverage_zero_for_clean_manifest() {
        assert_eq!(Assurance::compute_coverage(&clean_manifest()), 0.0);
    }

    #[test]
    fn coverage_full_for_leaking_manifest() {
        assert_eq!(Assurance::compute_coverage(&leaking_manifest()), 100.0);
    }

    #[test]
    fn coverage_partial_for_mixed_decisions() {
        let mut manifest = base_manifest();
        manifest.sources = vec![source("future", Some(0), Some(200))];
        manifest.decisions = vec![
            decision("dec1", 100, &["future"]),
            decision("dec2", 100, &[]),
        ];
        assert_eq!(Assurance::compute_coverage(&manifest), 50.0);
    }

    #[test]
    fn coverage_boundary_two_of_three_decisions() {
        let mut manifest = base_manifest();
        manifest.sources = vec![
            source("future", Some(0), Some(200)),
            source("past", Some(0), Some(50)),
        ];
        manifest.decisions = vec![
            decision("dec1", 100, &["future"]),
            decision("dec2", 100, &["future"]),
            decision("dec3", 100, &["past"]),
        ];
        let v = Assurance::compute_coverage(&manifest);
        assert!(
            (v - (2.0 / 3.0) * 100.0).abs() < 1e-9,
            "expected 66.666..., got {}",
            v
        );
    }

    #[test]
    fn assurance_new_and_default() {
        let a = Assurance::new();
        assert_eq!(a.coverage_percent, 0.0);
        assert!(!a.verified);
        let b = Assurance::default();
        assert_eq!(b.coverage_percent, 0.0);
        assert!(!b.verified);
    }

    fn vintage_manifest() -> tlb_manifest::PipelineManifest {
        let mut manifest = base_manifest();
        manifest.sources = vec![source("series", Some(0), Some(50))];
        manifest.decisions = vec![decision("dec1", 100, &["series"])];
        manifest.vintages = Some(vec![VintageSource {
            id: "series".into(),
            path: "vintages".into(),
            release_field: String::new(),
            valid_from_field: String::new(),
            valid_to_field: String::new(),
            value_field: String::new(),
        }]);
        manifest
    }

    fn chain_store(release_time: i128) -> tlb_dataset::DatasetStore {
        use tlb_core::{Ext, Interval, Vintage, VintageChain};
        let mut store = tlb_dataset::DatasetStore::new();
        let mut chain = VintageChain::new();
        chain.add(Vintage {
            release_time,
            valid_interval: Interval::closed(
                Ext::Finite(tlb_core::Stamp::new(0)),
                Ext::Finite(tlb_core::Stamp::new(200)),
            ),
            value: "v1".into(),
        });
        store.add_chain("series".to_string(), chain);
        store
    }

    #[test]
    fn certify_with_store_clean_chain_passes() {
        let manifest = vintage_manifest();
        let store = chain_store(50);
        assert_eq!(
            Assurance::certify_with_store(&manifest, Some(&store)),
            Ok("PASS".to_string())
        );
        // Without the store the chain is absent -> indeterminate.
        let without = Assurance::certify(&manifest);
        assert!(without.is_err());
        assert!(without.unwrap_err().contains("indeterminate"));
    }

    #[test]
    fn certify_with_store_late_revision_fails_with_violations() {
        let manifest = vintage_manifest();
        let store = chain_store(150);
        let result = Assurance::certify_with_store(&manifest, Some(&store));
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("violations"));
    }

    #[test]
    fn compute_coverage_with_store_works() {
        let manifest = vintage_manifest();
        let store = chain_store(150);
        // Late revision produces an L5 finding tied to dec1 -> full coverage.
        assert_eq!(
            Assurance::compute_coverage_with_store(&manifest, Some(&store)),
            100.0
        );
        let clean_store = chain_store(50);
        assert_eq!(
            Assurance::compute_coverage_with_store(&manifest, Some(&clean_store)),
            0.0
        );
    }
}
