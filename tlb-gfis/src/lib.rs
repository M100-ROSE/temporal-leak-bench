//! tlb-gfis — Adaptador para GFIS (Government Financial Information System).
//!
//! Este crate implementa a conversão entre o formato interno do temporal-leak-bench
//! (PipelineManifest, ProtocolLog, EvidenceChain) e o formato da API GFIS.
//!
//! **IMPORTANTE**: Aguarda especificação oficial do formato GFIS (entrada/saída/JSON schema).
//! Enquanto a especificação não for fornecida, este crate expõe *traits* e *stubs* tipados
//! para que o resto do sistema compile e possa ser estendido sem breaking changes.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub mod convert;
pub mod schema;

/// Erros do adaptador GFIS.
#[derive(Debug, Error)]
pub enum GfisError {
    #[error("Formato GFIS não suportado: {0}")]
    UnsupportedFormat(String),
    #[error("Campo obrigatório ausente: {0}")]
    MissingField(String),
    #[error("Erro de serialização: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Conversão inválida: {0}")]
    InvalidConversion(String),
    #[error("Schema version mismatch: esperado {expected}, encontrado {found}")]
    SchemaVersionMismatch { expected: u32, found: u32 },
}

/// Resultado padrão do adaptador.
pub type GfisResult<T> = Result<T, GfisError>;

/// Metadados de versão do protocolo GFIS.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GfisMeta {
    pub schema_version: u32,
    pub timestamp: String,          // ISO 8601
    pub source_system: String,      // ex: "temporal-leak-bench"
    pub correlation_id: Option<String>,
}

impl Default for GfisMeta {
    fn default() -> Self {
        Self {
            schema_version: 1,
            timestamp: chrono::Utc::now().to_rfc3339(),
            source_system: "temporal-leak-bench".into(),
            correlation_id: None,
        }
    }
}

/// Envelope genérico para payloads GFIS.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GfisEnvelope<T> {
    pub meta: GfisMeta,
    pub payload: T,
}

/// Trait para conversão de tipos internos -> GFIS.
pub trait ToGfis<T> {
    fn to_gfis(&self) -> GfisResult<T>;
}

/// Trait para conversão GFIS -> tipos internos.
pub trait FromGfis<T> {
    fn from_gfis(value: T) -> GfisResult<Self>
    where
        Self: Sized;
}

/// Placeholder para o payload de *manifesto* no formato GFIS.
/// Substituir quando a especificação for conhecida.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct GfisManifestPayload {
    pub pipeline_id: String,
    pub steps: Vec<GfisStep>,
    pub parameters: BTreeMap<String, serde_json::Value>,
}

/// Placeholder para um passo do pipeline no formato GFIS.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct GfisStep {
    pub step_id: String,
    pub step_type: String,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub constraints: BTreeMap<String, serde_json::Value>,
}

/// Placeholder para o payload de *log de protocolo* no formato GFIS.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct GfisProtocolLogPayload {
    pub log_id: String,
    pub events: Vec<GfisEvent>,
}

/// Placeholder para evento de protocolo GFIS.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct GfisEvent {
    pub event_id: String,
    pub event_type: String,
    pub timestamp: String,
    pub data: BTreeMap<String, serde_json::Value>,
}

/// Placeholder para payload de *evidence chain* GFIS.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct GfisEvidenceChainPayload {
    pub chain_id: String,
    pub entries: Vec<GfisEvidenceEntry>,
}

/// Placeholder para entrada de evidência GFIS.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct GfisEvidenceEntry {
    pub entry_id: String,
    pub hash: String,
    pub prev_hash: String,
    pub metadata: BTreeMap<String, serde_json::Value>,
}

/// Versão do schema GFIS esperada pelo adaptador.
pub const GFIS_SCHEMA_VERSION: u32 = 1;

/// Valida se o envelope tem a versão de schema esperada.
pub fn validate_schema_version(meta: &GfisMeta) -> GfisResult<()> {
    if meta.schema_version != GFIS_SCHEMA_VERSION {
        return Err(GfisError::SchemaVersionMismatch {
            expected: GFIS_SCHEMA_VERSION,
            found: meta.schema_version,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let payload = GfisManifestPayload::default();
        let envelope = GfisEnvelope {
            meta: GfisMeta::default(),
            payload,
        };
        let json = serde_json::to_string(&envelope).unwrap();
        let decoded: GfisEnvelope<GfisManifestPayload> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.meta.schema_version, 1);
    }

    #[test]
    fn validate_schema_ok() {
        let meta = GfisMeta::default();
        assert!(validate_schema_version(&meta).is_ok());
    }

    #[test]
    fn validate_schema_mismatch() {
        let mut meta = GfisMeta::default();
        meta.schema_version = 99;
        assert!(validate_schema_version(&meta).is_err());
    }
}