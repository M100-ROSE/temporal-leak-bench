use serde::{Deserialize, Serialize};
use tlb_core::Stamp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Availability {
    pub earliest: Option<Stamp>,
    pub latest: Option<Stamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceRole {
    Label,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SourceDecl {
    pub id: String,
    #[serde(default)]
    pub role: Option<SourceRole>,
    pub availability: Availability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Lateness {
    pub bounded_seconds: u64,
    pub unbounded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    HistoricalReplay,
    LiveProspective,
    RetrospectiveAnalysis,
    OnlineUpdate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmpPolicy {
    Strict,
    Weak,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorKind {
    Derive,
    Fit,
    Window,
    Conditional,
    Opaque,
    Transform,
    Stateful,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OperatorDecl {
    pub id: String,
    pub kind: OperatorKind,
    pub inputs: Vec<String>,
    #[serde(default)]
    pub max_delay_seconds: u64,
    #[serde(default)]
    pub closed_at: Option<Stamp>,
    #[serde(default)]
    pub lateness: Option<Lateness>,
    #[serde(default)]
    pub branches: Option<Vec<Vec<String>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ModelDecl {
    pub id: String,
    pub inputs: Vec<String>,
    pub fit_completion: Stamp,
    #[serde(default)]
    pub deployed: Option<Stamp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DecisionDecl {
    pub id: String,
    pub time: Stamp,
    #[serde(default)]
    pub feature_cutoff: Option<Stamp>,
    pub features: Vec<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VintageSource {
    pub id: String,
    pub path: String,
    #[serde(default)]
    pub release_field: String,
    #[serde(default)]
    pub valid_from_field: String,
    #[serde(default)]
    pub valid_to_field: String,
    #[serde(default)]
    pub value_field: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProtocolLogConfig {
    pub path: String,
    #[serde(default = "default_protocol_format")]
    pub format: String,
    #[serde(default)]
    pub include_findings: bool,
    #[serde(default)]
    pub include_vintage_resolution: bool,
}

fn default_protocol_format() -> String {
    "jsonl".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProfile {
    pub preset: Preset,
    pub comparison: CmpPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineManifest {
    pub schema_version: u32,
    pub task: TaskProfile,
    pub sources: Vec<SourceDecl>,
    pub operators: Vec<OperatorDecl>,
    pub models: Vec<ModelDecl>,
    pub decisions: Vec<DecisionDecl>,
    #[serde(default)]
    pub vintages: Option<Vec<VintageSource>>,
    #[serde(default)]
    pub protocol_log: Option<ProtocolLogConfig>,
    #[serde(default)]
    pub order_by: Option<String>,
    #[serde(default)]
    pub label_availability: Option<Availability>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manifest_deserialization_with_vintages_and_protocol_log() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": {
                "preset": "historical_replay",
                "comparison": "strict"
            },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [],
            "vintages": [
                {
                    "id": "v1",
                    "path": "path/to/vintage",
                    "release_field": "release_time",
                    "valid_from_field": "valid_from",
                    "valid_to_field": "valid_to",
                    "value_field": "value"
                }
            ],
            "protocol_log": {
                "path": "path/to/log",
                "format": "json",
                "include_findings": true,
                "include_vintage_resolution": false
            },
            "order_by": "timestamp",
            "label_availability": null
        }"#;

        let manifest: PipelineManifest =
            serde_json::from_str(manifest_json).expect("Manifest deserialization should work");
        assert_eq!(manifest.vintages.unwrap().len(), 1);
        let protocol_log = manifest.protocol_log.as_ref().unwrap();
        assert_eq!(protocol_log.path, "path/to/log");
        assert_eq!(protocol_log.format, "json");
        assert!(protocol_log.include_findings);
        assert!(!protocol_log.include_vintage_resolution);
    }
}
