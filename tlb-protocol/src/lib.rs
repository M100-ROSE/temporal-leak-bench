use tlb_core::Stamp;

pub struct ProtocolAuditor;

impl ProtocolAuditor {
    pub fn new() -> Self { Self }

    pub fn audit_protocol(manifest: &tlb_manifest::PipelineManifest) -> Vec<String> {
        Vec::new()
    }
}