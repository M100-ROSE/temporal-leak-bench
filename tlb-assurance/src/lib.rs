use tlb_detect::StructuralDetector;
use tlb_manifest::PipelineManifest;

#[derive(Clone, Debug)]
pub struct Assurance {
    pub coverage_percent: f64,
    pub verified: bool,
}

impl Assurance {
    pub fn new() -> Self {
        Self { coverage_percent: 0.0, verified: false }
    }

    pub fn compute_coverage(manifest: &PipelineManifest) -> f64 {
        let findings = StructuralDetector::run_checks(manifest);

        if manifest.decisions.is_empty() {
            return 0.0;
        }

        let total = manifest.decisions.len();
        let covered = manifest.decisions.iter().filter(|decision| {
            findings.iter().any(|f| {
                f.decision_id.as_deref() == Some(decision.id.as_str())
                    && (f.verdict == "Breached" || f.verdict == "Discharged")
            })
        }).count();

        (covered as f64 / total as f64) * 100.0
    }

    pub fn certify(manifest: &PipelineManifest) -> Result<String, String> {
        let coverage = Self::compute_coverage(manifest);
        if coverage >= 100.0 {
            Ok(format!("PASS (coverage {}%)", coverage))
        } else {
            Err(format!("FAIL (coverage {}%)", coverage))
        }
    }
}