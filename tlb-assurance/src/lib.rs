use tlb_core::Stamp;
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
        0.0
    }

    pub fn certify(manifest: &PipelineManifest) -> Result<String, String> {
        Err("Not yet implemented".to_owned())
    }
}