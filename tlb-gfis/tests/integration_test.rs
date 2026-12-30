use tlb_gfis::{GfisEnvelope, GfisMeta, GfisResult};

#[test]
fn test_basic_meta() {
    let meta = GfisMeta::default();
    assert_eq!(meta.schema_version, 1);
    assert_eq!(meta.source_system, "temporal-leak-bench");
}

#[test]
fn test_roundtrip() {
    let payload = tlb_gfis::GfisManifestPayload::default();
    let envelope = tlb_gfis::GfisEnvelope {
        meta: GfisMeta::default(),
        payload,
    };
    let json = serde_json::to_string(&envelope).unwrap();
    let decoded: tlb_gfis::GfisEnvelope<tlb_gfis::GfisManifestPayload> = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.meta.schema_version, 1);
    assert_eq!(decoded.payload.pipeline_id, "");
}