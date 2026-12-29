use tlb_manifest::PipelineManifest;

pub struct RefPipes;

impl RefPipes {
    pub fn new() -> Self { Self }

    pub fn load_fixtures() -> Vec<PipelineManifest> {
        Vec::new()
    }
}