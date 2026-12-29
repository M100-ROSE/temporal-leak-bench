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
}