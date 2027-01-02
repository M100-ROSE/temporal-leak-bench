use serde::{Deserialize, Serialize};
use tlb_core::Stamp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SourceDecl {
    pub id: String,
    #[serde(default)]
    pub role: Option<SourceRole>,
    #[serde(default)]
    pub value: Option<i32>,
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ModelDecl {
    pub id: String,
    pub inputs: Vec<String>,
    pub fit_completion: Stamp,
    #[serde(default)]
    pub deployed: Option<Stamp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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

    #[test]
    fn minimal_manifest_defaults_optional_fields() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": []
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        assert!(manifest.vintages.is_none());
        assert!(manifest.protocol_log.is_none());
        assert!(manifest.order_by.is_none());
        assert!(manifest.label_availability.is_none());
    }

    #[test]
    fn unknown_top_level_field_is_rejected() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [],
            "unexpected": true
        }"#;
        assert!(serde_json::from_str::<PipelineManifest>(manifest_json).is_err());
    }

    #[test]
    fn operator_kind_all_variants_roundtrip() {
        let kinds = [
            OperatorKind::Derive,
            OperatorKind::Fit,
            OperatorKind::Window,
            OperatorKind::Conditional,
            OperatorKind::Opaque,
            OperatorKind::Transform,
            OperatorKind::Stateful,
        ];
        for kind in kinds {
            let json = serde_json::to_string(&kind).unwrap();
            let back: OperatorKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, kind);
        }
        assert_eq!(
            serde_json::to_string(&OperatorKind::Transform).unwrap(),
            "\"transform\""
        );
        assert_eq!(
            serde_json::to_string(&OperatorKind::Stateful).unwrap(),
            "\"stateful\""
        );
    }

    #[test]
    fn protocol_log_config_defaults_format_and_flags() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [],
            "protocol_log": { "path": "log.jsonl" }
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        let config = manifest.protocol_log.unwrap();
        assert_eq!(config.path, "log.jsonl");
        assert_eq!(config.format, "jsonl");
        assert!(!config.include_findings);
        assert!(!config.include_vintage_resolution);
    }

    #[test]
    fn source_role_presets_and_policies_roundtrip() {
        let label: SourceRole = serde_json::from_str("\"label\"").unwrap();
        assert_eq!(label, SourceRole::Label);

        for preset in [
            Preset::HistoricalReplay,
            Preset::LiveProspective,
            Preset::RetrospectiveAnalysis,
            Preset::OnlineUpdate,
        ] {
            let json = serde_json::to_string(&preset).unwrap();
            assert_eq!(serde_json::from_str::<Preset>(&json).unwrap(), preset);
        }

        for policy in [CmpPolicy::Strict, CmpPolicy::Weak] {
            let json = serde_json::to_string(&policy).unwrap();
            assert_eq!(serde_json::from_str::<CmpPolicy>(&json).unwrap(), policy);
        }

        let lateness: Lateness =
            serde_json::from_str(r#"{"bounded_seconds":5,"unbounded":false}"#).unwrap();
        assert_eq!(lateness.bounded_seconds, 5);
        assert!(!lateness.unbounded);
    }

    #[test]
    fn vintage_source_defaults_optional_field_names() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [],
            "vintages": [ { "id": "s1", "path": "vintages" } ]
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        let vintages = manifest.vintages.unwrap();
        assert_eq!(vintages.len(), 1);
        assert_eq!(vintages[0].id, "s1");
        assert_eq!(vintages[0].path, "vintages");
        assert_eq!(vintages[0].release_field, "");
        assert_eq!(vintages[0].valid_from_field, "");
        assert_eq!(vintages[0].valid_to_field, "");
        assert_eq!(vintages[0].value_field, "");
    }

    #[test]
    fn unknown_fields_in_nested_structs_are_rejected() {
        let base = |extra_field: &str, extra_value: &str, section: &str| {
            let sources = if section == "source" {
                format!(
                    r#"[{{"id":"s1","availability":{{"earliest":0,"latest":50}},"{extra_field}":{extra_value}}}]"#
                )
            } else {
                r#"[{"id":"s1","availability":{"earliest":0,"latest":50}}]"#.to_string()
            };
            let operators = if section == "operator" {
                format!(
                    r#"[{{"id":"op1","kind":"derive","inputs":["s1"],"{extra_field}":{extra_value}}}]"#
                )
            } else {
                "[]".to_string()
            };
            let models = if section == "model" {
                format!(
                    r#"[{{"id":"m1","inputs":["s1"],"fit_completion":60,"{extra_field}":{extra_value}}}]"#
                )
            } else {
                "[]".to_string()
            };
            let decisions = if section == "decision" {
                format!(
                    r#"[{{"id":"dec1","time":100,"features":["s1"],"{extra_field}":{extra_value}}}]"#
                )
            } else {
                r#"[{"id":"dec1","time":100,"features":["s1"]}]"#.to_string()
            };
            let vintages = if section == "vintage" {
                format!(r#"[{{"id":"s1","path":"v","{extra_field}":{extra_value}}}]"#)
            } else {
                "null".to_string()
            };
            let protocol_log = if section == "protocol_log" {
                format!(r#"{{"path":"log.jsonl","{extra_field}":{extra_value}}}"#)
            } else {
                "null".to_string()
            };
            let availability_extra = if section == "availability" {
                format!(r#","{extra_field}":{extra_value}"#)
            } else {
                String::new()
            };
            format!(
                r#"{{
                    "schema_version": 1,
                    "task": {{ "preset": "historical_replay", "comparison": "strict" }},
                    "sources": {sources},
                    "operators": {operators},
                    "models": {models},
                    "decisions": {decisions},
                    "vintages": {vintages},
                    "protocol_log": {protocol_log},
                    "label_availability": {{"earliest":0,"latest":50{availability_extra}}}
                }}"#
            )
        };

        for section in [
            "source",
            "operator",
            "model",
            "decision",
            "vintage",
            "protocol_log",
            "availability",
        ] {
            let json = base("bogus", "true", section);
            assert!(
                serde_json::from_str::<PipelineManifest>(&json).is_err(),
                "unknown field in {} should be rejected",
                section
            );
        }
    }

    #[test]
    fn full_manifest_roundtrip_preserves_data() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "weak" },
            "sources": [ { "id": "src1", "role": "label", "availability": { "earliest": 0, "latest": 50 } } ],
            "operators": [ { "id": "op1", "kind": "transform", "inputs": ["src1"], "max_delay_seconds": 3 } ],
            "models": [ { "id": "m1", "inputs": ["op1"], "fit_completion": 60, "deployed": 70 } ],
            "decisions": [ { "id": "dec1", "time": 100, "feature_cutoff": 90, "features": ["op1"], "model": "m1" } ],
            "vintages": [ { "id": "src1", "path": "vintages", "release_field": "r" } ],
            "protocol_log": { "path": "log.jsonl", "format": "jsonl", "include_findings": true, "include_vintage_resolution": true },
            "order_by": "time",
            "label_availability": { "earliest": 0, "latest": 50 }
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        let serialized = serde_json::to_string(&manifest).unwrap();
        let back: PipelineManifest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(back.task.comparison, CmpPolicy::Weak);
        assert_eq!(back.sources[0].role, Some(SourceRole::Label));
        assert_eq!(back.operators[0].kind, OperatorKind::Transform);
        assert_eq!(back.operators[0].max_delay_seconds, 3);
        assert_eq!(back.order_by.as_deref(), Some("time"));
        assert!(back.label_availability.is_some());
        assert!(back.protocol_log.unwrap().include_vintage_resolution);
    }

    #[test]
    fn vintages_empty_is_none() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": []
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        assert!(manifest.vintages.is_none());
    }

    #[test]
    fn vintages_single_roundtrip() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [],
            "vintages": [ { "id": "v1", "path": "p" } ]
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        let vintages = manifest.vintages.unwrap();
        assert_eq!(vintages.len(), 1);
        assert_eq!(vintages[0].id, "v1");
        assert_eq!(vintages[0].path, "p");
    }

    #[test]
    fn vintages_multiple_roundtrip() {
        let manifest_json = r#"{
            "schema_version": 1,
            "task": { "preset": "historical_replay", "comparison": "strict" },
            "sources": [],
            "operators": [],
            "models": [],
            "decisions": [],
            "vintages": [
                { "id": "v1", "path": "p1", "release_field": "r1" },
                { "id": "v2", "path": "p2", "release_field": "r2" }
            ]
        }"#;
        let manifest: PipelineManifest = serde_json::from_str(manifest_json).unwrap();
        assert_eq!(manifest.vintages.unwrap().len(), 2);
    }

    #[test]
    fn operator_kind_variants_roundtrip() {
        for kind in [
            OperatorKind::Derive,
            OperatorKind::Fit,
            OperatorKind::Window,
            OperatorKind::Conditional,
            OperatorKind::Opaque,
            OperatorKind::Transform,
            OperatorKind::Stateful,
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            let back: OperatorKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, kind);
        }
    }

    #[test]
    fn preset_roundtrip() {
        for preset in [
            Preset::HistoricalReplay,
            Preset::LiveProspective,
            Preset::RetrospectiveAnalysis,
            Preset::OnlineUpdate,
        ] {
            let json = serde_json::to_string(&preset).unwrap();
            assert_eq!(serde_json::from_str::<Preset>(&json).unwrap(), preset);
        }
    }

    #[test]
    fn cmp_policy_roundtrip() {
        for policy in [CmpPolicy::Strict, CmpPolicy::Weak] {
            let json = serde_json::to_string(&policy).unwrap();
            assert_eq!(serde_json::from_str::<CmpPolicy>(&json).unwrap(), policy);
        }
    }

    #[test]
    fn source_role_label_roundtrip() {
        let label: SourceRole = serde_json::from_str("\"label\"").unwrap();
        assert_eq!(label, SourceRole::Label);
    }

    #[test]
    fn source_without_role_is_none() {
        let json = r#"{"schema_version": 1, "task": {"preset": "historical_replay", "comparison": "strict"}, "sources": [{"id":"s1","availability":{"earliest":0,"latest":50}}], "operators": [], "models": [], "decisions": []}"#;
        let manifest: PipelineManifest = serde_json::from_str(json).unwrap();
        assert!(manifest.sources[0].role.is_none());
    }

    #[test]
    fn label_availability_roundtrip() {
        let json = r#"{"schema_version": 1, "task": {"preset": "historical_replay", "comparison": "strict"}, "sources": [{"id":"s1","role":"label","availability":{"earliest":0,"latest":50}}], "operators": [], "models": [], "decisions": []}"#;
        let manifest: PipelineManifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.sources[0].role, Some(SourceRole::Label));
        assert_eq!(
            manifest.sources[0].availability.earliest,
            Some(Stamp::new(0))
        );
        assert_eq!(
            manifest.sources[0].availability.latest,
            Some(Stamp::new(50))
        );
    }
}
