use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tlb_core::{read_text_limited, write_text_atomic, Finding, Verdict};
use tlb_manifest::PipelineManifest;

const MAX_PROTOCOL_LOG_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolEventKind {
    DataRelease,
    ModelFit,
    ModelDeploy,
    Decision,
    LabelRelease,
    Other,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ProtocolEvent {
    pub id: String,
    pub kind: ProtocolEventKind,
    pub at: i128,
    pub subject: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ProtocolLog {
    pub events: Vec<ProtocolEvent>,
}

impl ProtocolLog {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn add(&mut self, event: ProtocolEvent) {
        self.events.push(event);
    }

    /// Parse a JSON Lines (jsonl) protocol log. One event per non-empty line.
    /// Duplicate event ids are rejected with the offending id and 1-based line.
    pub fn from_jsonl(input: &str) -> Result<Self, String> {
        let mut log = ProtocolLog::new();
        let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (idx, line) in input.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: ProtocolEvent = serde_json::from_str(trimmed)
                .map_err(|e| format!("protocol log line {}: {}", idx + 1, e))?;
            if event.id.trim().is_empty() || event.subject.trim().is_empty() {
                return Err(format!(
                    "invalid protocol event at line {}: empty id or subject",
                    idx + 1
                ));
            }
            if !seen_ids.insert(event.id.clone()) {
                return Err(format!(
                    "duplicate protocol event id '{}' at line {}",
                    event.id,
                    idx + 1
                ));
            }
            log.events.push(event);
        }
        Ok(log)
    }

    /// Serialize the log to canonical JSON Lines (events sorted by `at`, then id).
    pub fn to_jsonl(&self) -> String {
        let mut sorted: Vec<&ProtocolEvent> = self.events.iter().collect();
        sorted.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.id.cmp(&b.id)));
        let mut out = String::new();
        for event in sorted {
            if let Ok(line) = serde_json::to_string(event) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let content = read_text_limited(path, MAX_PROTOCOL_LOG_BYTES)?;
        Self::from_jsonl(&content)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        write_text_atomic(path, &self.to_jsonl())
    }

    /// Deterministic view of events for one subject, ordered by `at` then id.
    pub fn events_for(&self, subject: &str) -> Vec<&ProtocolEvent> {
        let mut events: Vec<&ProtocolEvent> = self
            .events
            .iter()
            .filter(|e| e.subject == subject)
            .collect();
        events.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.id.cmp(&b.id)));
        events
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolPolicy {
    #[serde(default = "default_true")]
    pub forbid_fit_after_decision: bool,
    #[serde(default = "default_true")]
    pub forbid_deploy_after_decision: bool,
    #[serde(default = "default_true")]
    pub require_events_for_model: bool,
    #[serde(default = "default_true")]
    pub forbid_deploy_before_fit: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ProtocolPolicy {
    fn default() -> Self {
        Self {
            forbid_fit_after_decision: true,
            forbid_deploy_after_decision: true,
            require_events_for_model: true,
            forbid_deploy_before_fit: true,
        }
    }
}

pub struct ProtocolAuditor;

impl ProtocolAuditor {
    pub fn new() -> Self {
        Self
    }

    /// Legacy entry point kept for compatibility: returns human-readable
    /// summaries of protocol issues found in the manifest alone (no log).
    pub fn audit_protocol(manifest: &PipelineManifest) -> Vec<String> {
        let mut warnings = Vec::new();
        for decision in &manifest.decisions {
            if let Some(model_id) = &decision.model {
                let log = ProtocolLog::new();
                let events = log.events_for(model_id);
                if events.is_empty() {
                    warnings.push(format!(
                        "L9: no protocol events available for model '{}' used by decision '{}'",
                        model_id, decision.id
                    ));
                }
            }
        }
        warnings
    }

    /// L9: cross-check decisions against an experimental protocol log.
    ///
    /// Rules (all governed by `ProtocolPolicy`):
    /// - If a model used by a decision has no protocol events and
    ///   `require_events_for_model` is set, the decision is `Indeterminate`.
    /// - If the model's latest fit event is after the decision time and
    ///   `forbid_fit_after_decision` is set, the decision is a `Violation`.
    /// - If the model's latest deploy event is after the decision time and
    ///   `forbid_deploy_after_decision` is set, the decision is a `Violation`.
    /// - If the earliest deploy event is before the latest fit event and
    ///   `forbid_deploy_before_fit` is set, the decision is a `Violation`.
    pub fn audit(
        manifest: &PipelineManifest,
        log: &ProtocolLog,
        policy: &ProtocolPolicy,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Group events by subject once, sorted by `(at, id)` equivalently to
        // `events_for`, so decisions sharing a model reuse the same slice.
        let mut groups: BTreeMap<&str, Vec<&ProtocolEvent>> = BTreeMap::new();
        for event in &log.events {
            groups
                .entry(event.subject.as_str())
                .or_default()
                .push(event);
        }
        for group in groups.values_mut() {
            group.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.id.cmp(&b.id)));
        }

        for decision in &manifest.decisions {
            let decision_time = decision.time.0;
            let mut verdict: Option<Verdict> = None;

            if let Some(model_id) = &decision.model {
                let events: &[&ProtocolEvent] = groups
                    .get(model_id.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                if events.is_empty() {
                    if policy.require_events_for_model {
                        verdict = Some(Verdict::Indeterminate);
                    }
                } else {
                    let fit_ats: Vec<i128> = events
                        .iter()
                        .filter(|e| e.kind == ProtocolEventKind::ModelFit)
                        .map(|e| e.at)
                        .collect();
                    let deploy_ats: Vec<i128> = events
                        .iter()
                        .filter(|e| e.kind == ProtocolEventKind::ModelDeploy)
                        .map(|e| e.at)
                        .collect();

                    if policy.forbid_fit_after_decision {
                        if let Some(&fit) = fit_ats.iter().max() {
                            if fit > decision_time {
                                verdict = Some(Verdict::Violation);
                            }
                        }
                    }

                    if policy.forbid_deploy_after_decision && verdict.is_none() {
                        if let Some(&deploy) = deploy_ats.iter().max() {
                            if deploy > decision_time {
                                verdict = Some(Verdict::Violation);
                            }
                        }
                    }

                    if policy.forbid_deploy_before_fit && verdict.is_none() {
                        if let (Some(&earliest_deploy), Some(&latest_fit)) =
                            (deploy_ats.iter().min(), fit_ats.iter().max())
                        {
                            if earliest_deploy < latest_fit {
                                verdict = Some(Verdict::Violation);
                            }
                        }
                    }

                    if verdict.is_none()
                        && policy.require_events_for_model
                        && (fit_ats.is_empty() && deploy_ats.is_empty())
                    {
                        verdict = Some(Verdict::Indeterminate);
                    }
                }
            }

            if let Some(v) = verdict {
                findings.push(Finding {
                    class: "L9".to_string(),
                    verdict: v,
                    decision_id: Some(decision.id.clone()),
                });
            }
        }

        findings
    }
}

impl Default for ProtocolAuditor {
    fn default() -> Self {
        Self::new()
    }
}

/// Gateway: generates a `ProtocolLog` automatically from a manifest so that
/// audit runs always have protocol events available for L9. The gateway
/// records: `ModelFit`/`ModelDeploy` for each model (at `fit_completion` and
/// `deployed`), `Decision` for each decision (at `time`), and
/// `LabelRelease` for each source with `role: "label"` (at `earliest`).
pub fn generate_gateway_log(manifest: &tlb_manifest::PipelineManifest) -> ProtocolLog {
    use tlb_manifest::SourceRole;

    let mut log = ProtocolLog::new();

    for source in &manifest.sources {
        if source.role == Some(SourceRole::Label) {
            if let Some(earliest) = source.availability.earliest {
                log.add(ProtocolEvent {
                    id: format!("label_{}", source.id),
                    kind: ProtocolEventKind::LabelRelease,
                    at: earliest.0,
                    subject: source.id.clone(),
                    note: None,
                });
            }
        }
    }

    for model in &manifest.models {
        log.add(ProtocolEvent {
            id: format!("fit_{}", model.id),
            kind: ProtocolEventKind::ModelFit,
            at: model.fit_completion.0,
            subject: model.id.clone(),
            note: None,
        });
        if let Some(deployed) = model.deployed {
            log.add(ProtocolEvent {
                id: format!("deploy_{}", model.id),
                kind: ProtocolEventKind::ModelDeploy,
                at: deployed.0,
                subject: model.id.clone(),
                note: None,
            });
        }
    }

    for decision in &manifest.decisions {
        log.add(ProtocolEvent {
            id: format!("dec_{}", decision.id),
            kind: ProtocolEventKind::Decision,
            at: decision.time.0,
            subject: decision.id.clone(),
            note: None,
        });
    }

    // Canonical order: by `at`, then `id`.
    log.events
        .sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.id.cmp(&b.id)));
    log
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlb_core::Stamp;
    use tlb_manifest::{
        Availability, CmpPolicy, DecisionDecl, ModelDecl, PipelineManifest, Preset, SourceDecl,
        TaskProfile,
    };

    fn manifest_with_model(model_time: i128, decision_time: i128) -> PipelineManifest {
        PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: CmpPolicy::Strict,
            },
            sources: vec![SourceDecl {
                id: "src1".into(),
                role: None,
                value: None,
                availability: Availability {
                    earliest: Some(Stamp::new(0)),
                    latest: Some(Stamp::new(50)),
                },
            }],
            operators: vec![],
            models: vec![ModelDecl {
                id: "m1".into(),
                inputs: vec!["src1".into()],
                fit_completion: Stamp::new(model_time),
                deployed: Some(Stamp::new(model_time)),
            }],
            decisions: vec![DecisionDecl {
                id: "dec1".into(),
                time: Stamp::new(decision_time),
                feature_cutoff: Some(Stamp::new(decision_time)),
                features: vec![],
                model: Some("m1".into()),
            }],
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        }
    }

    fn event(id: &str, kind: ProtocolEventKind, at: i128, subject: &str) -> ProtocolEvent {
        ProtocolEvent {
            id: id.to_string(),
            kind,
            at,
            subject: subject.to_string(),
            note: None,
        }
    }

    #[test]
    fn jsonl_roundtrip_is_sorted() {
        let mut log = ProtocolLog::new();
        log.add(event("e2", ProtocolEventKind::ModelDeploy, 60, "m1"));
        log.add(event("e1", ProtocolEventKind::ModelFit, 50, "m1"));

        let jsonl = log.to_jsonl();
        let parsed = ProtocolLog::from_jsonl(&jsonl).unwrap();
        assert_eq!(parsed.events.len(), 2);
        let ordered = parsed.events_for("m1");
        assert_eq!(ordered[0].id, "e1");
        assert_eq!(ordered[1].id, "e2");
    }

    #[test]
    fn fit_after_decision_is_violation() {
        let manifest = manifest_with_model(200, 100);
        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 200, "m1"));
        log.add(event("d1", ProtocolEventKind::ModelDeploy, 210, "m1"));

        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        assert!(findings
            .iter()
            .any(|f| f.class == "L9" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn missing_events_is_indeterminate() {
        let manifest = manifest_with_model(50, 100);
        let log = ProtocolLog::new();
        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        assert!(findings
            .iter()
            .any(|f| f.class == "L9" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn clean_protocol_passes() {
        let manifest = manifest_with_model(50, 100);
        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 50, "m1"));
        log.add(event("d1", ProtocolEventKind::ModelDeploy, 60, "m1"));
        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        assert!(
            findings.is_empty(),
            "expected no L9 findings, got {:?}",
            findings
        );
    }

    #[test]
    fn deploy_before_fit_is_violation() {
        let manifest = manifest_with_model(50, 100);
        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 80, "m1"));
        log.add(event("d1", ProtocolEventKind::ModelDeploy, 60, "m1"));
        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        assert!(findings
            .iter()
            .any(|f| f.class == "L9" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn deploy_after_decision_is_violation() {
        let manifest = manifest_with_model(50, 100);
        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 50, "m1"));
        log.add(event("d1", ProtocolEventKind::ModelDeploy, 150, "m1"));
        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        assert!(findings
            .iter()
            .any(|f| f.class == "L9" && f.verdict == Verdict::Violation));
    }

    #[test]
    fn policy_can_disable_violation_rules() {
        let manifest = manifest_with_model(200, 100);
        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 200, "m1"));
        log.add(event("d1", ProtocolEventKind::ModelDeploy, 210, "m1"));
        let policy = ProtocolPolicy {
            forbid_fit_after_decision: false,
            forbid_deploy_after_decision: false,
            require_events_for_model: true,
            forbid_deploy_before_fit: false,
        };
        let findings = ProtocolAuditor::audit(&manifest, &log, &policy);
        assert!(
            findings.is_empty(),
            "expected no findings, got {:?}",
            findings
        );
    }

    #[test]
    fn missing_events_tolerated_when_requirement_disabled() {
        let manifest = manifest_with_model(50, 100);
        let log = ProtocolLog::new();
        let policy = ProtocolPolicy {
            forbid_fit_after_decision: true,
            forbid_deploy_after_decision: true,
            require_events_for_model: false,
            forbid_deploy_before_fit: true,
        };
        let findings = ProtocolAuditor::audit(&manifest, &log, &policy);
        assert!(findings.is_empty());
    }

    #[test]
    fn events_with_only_other_kinds_do_not_satisfy_fit_deploy_requirement() {
        let manifest = manifest_with_model(50, 100);
        let mut log = ProtocolLog::new();
        log.add(event("o1", ProtocolEventKind::Other, 40, "m1"));
        log.add(event("o2", ProtocolEventKind::DataRelease, 45, "m1"));
        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        // No fit/deploy events are present, so the required lifecycle is unverified.
        assert!(findings
            .iter()
            .any(|f| f.class == "L9" && f.verdict == Verdict::Indeterminate));
    }

    #[test]
    fn decision_without_model_is_ignored() {
        let mut manifest = manifest_with_model(50, 100);
        manifest.decisions[0].model = None;
        let log = ProtocolLog::new();
        let findings = ProtocolAuditor::audit(&manifest, &log, &ProtocolPolicy::default());
        assert!(findings.is_empty());
    }

    #[test]
    fn legacy_audit_protocol_warns_for_model_without_log() {
        let manifest = manifest_with_model(50, 100);
        let warnings = ProtocolAuditor::audit_protocol(&manifest);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("m1"));
        assert!(warnings[0].contains("dec1"));

        let mut no_model = manifest_with_model(50, 100);
        no_model.decisions[0].model = None;
        assert!(ProtocolAuditor::audit_protocol(&no_model).is_empty());
    }

    #[test]
    fn new_and_default_auditor_exist() {
        let _ = ProtocolAuditor::new();
        fn assert_default<T: Default>() {}
        assert_default::<ProtocolAuditor>();
    }

    #[test]
    fn jsonl_parser_skips_blank_lines_and_reports_bad_line() {
        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 50, "m1"));
        let jsonl = log.to_jsonl();
        let padded = format!("\n{}\n\n", jsonl.trim_end());
        let parsed = ProtocolLog::from_jsonl(&padded).unwrap();
        assert_eq!(parsed.events.len(), 1);

        let err = ProtocolLog::from_jsonl("not-json\n").unwrap_err();
        assert!(err.contains("line 1"), "unexpected error: {}", err);
    }

    #[test]
    fn jsonl_sort_tiebreak_by_id_and_events_for_filters() {
        let mut log = ProtocolLog::new();
        log.add(event("b", ProtocolEventKind::ModelFit, 10, "m1"));
        log.add(event("a", ProtocolEventKind::ModelFit, 10, "m1"));
        log.add(event("c", ProtocolEventKind::ModelFit, 20, "m2"));

        let lines = log.to_jsonl();
        let first = lines.lines().next().unwrap();
        assert!(
            first.contains("\"a\""),
            "expected id 'a' first, got {}",
            first
        );

        assert_eq!(log.events_for("m1").len(), 2);
        assert!(log.events_for("m2").len() == 1);
        assert!(log.events_for("missing").is_empty());
    }

    #[test]
    fn log_save_and_load_roundtrip() {
        let path =
            std::env::temp_dir().join(format!("tlb-protocol-log-{}.jsonl", std::process::id()));
        let path_str = path.to_str().unwrap();

        let mut log = ProtocolLog::new();
        log.add(event("f1", ProtocolEventKind::ModelFit, 50, "m1"));
        log.add(event("dec1", ProtocolEventKind::Decision, 100, "dec1"));
        log.save(path_str).unwrap();

        let loaded = ProtocolLog::load(path_str).unwrap();
        assert_eq!(loaded.events.len(), 2);
        assert_eq!(loaded.events[0].kind, ProtocolEventKind::ModelFit);
        assert_eq!(loaded.events[0].subject, "m1");

        let missing = ProtocolLog::load("/this/path/does/not/exist.jsonl");
        assert!(missing.is_err());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn generate_gateway_log_creates_events_from_manifest() {
        let manifest = manifest_with_model(50, 100);
        let log = generate_gateway_log(&manifest);
        assert_eq!(log.events.len(), 3);
        assert!(log.events.iter().any(|e| e.id == "fit_m1"
            && e.kind == ProtocolEventKind::ModelFit
            && e.at == 50
            && e.subject == "m1"));
        assert!(log.events.iter().any(|e| e.id == "deploy_m1"
            && e.kind == ProtocolEventKind::ModelDeploy
            && e.at == 50
            && e.subject == "m1"));
        assert!(log.events.iter().any(|e| e.id == "dec_dec1"
            && e.kind == ProtocolEventKind::Decision
            && e.at == 100
            && e.subject == "dec1"));
    }

    #[test]
    fn policy_serde_defaults_all_flags_true() {
        let policy: ProtocolPolicy = serde_json::from_str("{}").unwrap();
        assert!(policy.forbid_fit_after_decision);
        assert!(policy.forbid_deploy_after_decision);
        assert!(policy.require_events_for_model);
        assert!(policy.forbid_deploy_before_fit);

        let custom: ProtocolPolicy =
            serde_json::from_str(r#"{"forbid_fit_after_decision": false}"#).unwrap();
        assert!(!custom.forbid_fit_after_decision);
        assert!(custom.forbid_deploy_after_decision);
    }

    #[test]
    fn event_note_is_optional_in_json() {
        let ev: ProtocolEvent =
            serde_json::from_str(r#"{"id":"e1","kind":"data_release","at":10,"subject":"s1"}"#)
                .unwrap();
        assert_eq!(ev.kind, ProtocolEventKind::DataRelease);
        assert!(ev.note.is_none());
    }

    #[test]
    fn jsonl_rejects_duplicate_event_ids() {
        let input = concat!(
            r#"{"id":"e1","kind":"model_fit","at":10,"subject":"m1"}"#,
            "\n",
            r#"{"id":"e1","kind":"model_deploy","at":20,"subject":"m1"}"#,
            "\n",
        );
        let err = ProtocolLog::from_jsonl(input).unwrap_err();
        assert!(err.contains("e1"), "unexpected error: {}", err);
        assert!(err.contains("line 2"), "unexpected error: {}", err);

        let valid = concat!(
            r#"{"id":"e1","kind":"model_fit","at":10,"subject":"m1"}"#,
            "\n",
            r#"{"id":"e2","kind":"model_deploy","at":20,"subject":"m1"}"#,
            "\n",
        );
        assert_eq!(ProtocolLog::from_jsonl(valid).unwrap().events.len(), 2);
    }

    #[test]
    fn event_and_policy_reject_unknown_fields() {
        let event_json = r#"{"id":"e1","kind":"data_release","at":10,"subject":"s1","extra":true}"#;
        assert!(serde_json::from_str::<ProtocolEvent>(event_json).is_err());

        let policy_json = r#"{"forbid_fit_after_decision":false,"extra":true}"#;
        assert!(serde_json::from_str::<ProtocolPolicy>(policy_json).is_err());
    }

    #[test]
    fn jsonl_rejects_empty_id_or_subject() {
        let empty_id = r#"{"id":"","kind":"model_fit","at":10,"subject":"m1"}"#;
        let err = ProtocolLog::from_jsonl(empty_id).unwrap_err();
        assert!(err.contains("line 1"), "unexpected error: {}", err);

        let blank_id = r#"{"id":"   ","kind":"model_fit","at":10,"subject":"m1"}"#;
        let err = ProtocolLog::from_jsonl(blank_id).unwrap_err();
        assert!(err.contains("line 1"), "unexpected error: {}", err);

        let empty_subject = concat!(
            r#"{"id":"e1","kind":"model_fit","at":10,"subject":"m1"}"#,
            "\n",
            r#"{"id":"e2","kind":"model_fit","at":20,"subject":""}"#,
            "\n",
        );
        let err = ProtocolLog::from_jsonl(empty_subject).unwrap_err();
        assert!(err.contains("line 2"), "unexpected error: {}", err);

        let blank_subject = r#"{"id":"e1","kind":"model_fit","at":10,"subject":"  "}"#;
        let err = ProtocolLog::from_jsonl(blank_subject).unwrap_err();
        assert!(err.contains("line 1"), "unexpected error: {}", err);

        let valid = concat!(
            r#"{"id":"e1","kind":"model_fit","at":10,"subject":"m1"}"#,
            "\n",
            r#"{"id":"e2","kind":"model_deploy","at":20,"subject":"m1"}"#,
            "\n",
        );
        assert_eq!(ProtocolLog::from_jsonl(valid).unwrap().events.len(), 2);
    }

    fn multi_subject_manifest() -> PipelineManifest {
        let mut manifest = manifest_with_model(50, 100);
        manifest.models.push(ModelDecl {
            id: "m_late".into(),
            inputs: vec!["src1".into()],
            fit_completion: Stamp::new(50),
            deployed: Some(Stamp::new(150)),
        });
        manifest.models.push(ModelDecl {
            id: "m_unused".into(),
            inputs: vec!["src1".into()],
            fit_completion: Stamp::new(50),
            deployed: Some(Stamp::new(60)),
        });
        manifest.decisions = vec![
            DecisionDecl {
                id: "dec_ok".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m1".into()),
            },
            DecisionDecl {
                id: "dec_late".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("m_late".into()),
            },
            DecisionDecl {
                id: "dec_missing".into(),
                time: Stamp::new(100),
                feature_cutoff: Some(Stamp::new(100)),
                features: vec![],
                model: Some("ghost".into()),
            },
        ];
        manifest
    }

    #[test]
    fn audit_groups_by_subject_and_matches_per_decision_verdicts() {
        let manifest = multi_subject_manifest();
        let mut log = ProtocolLog::new();
        log.add(event("f_m1", ProtocolEventKind::ModelFit, 50, "m1"));
        log.add(event("d_m1", ProtocolEventKind::ModelDeploy, 60, "m1"));
        log.add(event("f_late", ProtocolEventKind::ModelFit, 50, "m_late"));
        log.add(event(
            "d_late",
            ProtocolEventKind::ModelDeploy,
            150,
            "m_late",
        ));
        log.add(event("x_unused", ProtocolEventKind::Other, 1, "m_unused"));

        let policy = ProtocolPolicy::default();
        let findings = ProtocolAuditor::audit(&manifest, &log, &policy);
        // dec_ok passes (no finding); dec_late violation; dec_missing indeterminate.
        assert_eq!(findings.len(), 2, "unexpected findings: {:?}", findings);
        assert!(findings.iter().any(|f| f.class == "L9"
            && f.verdict == Verdict::Violation
            && f.decision_id.as_deref() == Some("dec_late")));
        assert!(findings.iter().any(|f| f.class == "L9"
            && f.verdict == Verdict::Indeterminate
            && f.decision_id.as_deref() == Some("dec_missing")));

        // Idempotent and independent of unrelated subjects.
        assert_eq!(findings, ProtocolAuditor::audit(&manifest, &log, &policy));
        assert_eq!(findings, ProtocolAuditor::audit(&manifest, &log, &policy));
    }

    #[test]
    fn audit_repeated_decisions_sharing_model_stay_stable() {
        let mut manifest = multi_subject_manifest();
        manifest.decisions.push(DecisionDecl {
            id: "dec_late_2".into(),
            time: Stamp::new(100),
            feature_cutoff: Some(Stamp::new(100)),
            features: vec![],
            model: Some("m_late".into()),
        });
        let mut log = ProtocolLog::new();
        log.add(event("f_late", ProtocolEventKind::ModelFit, 50, "m_late"));
        log.add(event(
            "d_late",
            ProtocolEventKind::ModelDeploy,
            150,
            "m_late",
        ));
        log.add(event("f_m1", ProtocolEventKind::ModelFit, 50, "m1"));
        log.add(event("d_m1", ProtocolEventKind::ModelDeploy, 60, "m1"));

        let policy = ProtocolPolicy::default();
        let findings = ProtocolAuditor::audit(&manifest, &log, &policy);
        let late: Vec<_> = findings
            .iter()
            .filter(|f| f.verdict == Verdict::Violation)
            .collect();
        assert_eq!(late.len(), 2, "unexpected findings: {:?}", findings);
        assert_eq!(late[0].decision_id.as_deref(), Some("dec_late"));
        assert_eq!(late[1].decision_id.as_deref(), Some("dec_late_2"));
        assert_eq!(findings, ProtocolAuditor::audit(&manifest, &log, &policy));
    }
}
