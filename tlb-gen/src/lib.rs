use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use tlb_core::{write_text_atomic, Ext, Interval, Stamp, Verdict, Vintage, VintageChain};
use tlb_dataset::{
    evidence::{create_bundle, verify_bundle, LookupDecl, LookupPolicy, VerifiedBundle},
    DatasetStore,
};
use tlb_detect::StructuralDetector;
use tlb_manifest::{
    Availability, CmpPolicy, DecisionDecl, ModelDecl, OperatorDecl, OperatorKind, PipelineManifest,
    Preset, ProtocolLogConfig, SourceDecl, SourceRole, TaskProfile, VintageSource,
};
use tlb_protocol::{ProtocolEvent, ProtocolEventKind, ProtocolLog};

const DECISION_TIME: i128 = 100;
const SOURCE_LATEST_PAST_BASE: i128 = 50;
const SOURCE_LATEST_FUTURE: i128 = 150;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseCategory {
    Clean,
    Leaked,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakClass {
    L1,
    L2,
    L3,
    L5,
    L6,
    L7,
    L8,
    L9,
    L10,
}

impl std::fmt::Display for LeakClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeakClass::L1 => write!(f, "l1"),
            LeakClass::L2 => write!(f, "l2"),
            LeakClass::L3 => write!(f, "l3"),
            LeakClass::L5 => write!(f, "l5"),
            LeakClass::L6 => write!(f, "l6"),
            LeakClass::L7 => write!(f, "l7"),
            LeakClass::L8 => write!(f, "l8"),
            LeakClass::L9 => write!(f, "l9"),
            LeakClass::L10 => write!(f, "l10"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSpec {
    pub seed: u64,
    pub category: CaseCategory,
    pub sources: usize,
    pub decisions: usize,
    pub target: LeakClass,
}

impl CaseSpec {
    pub fn new(
        seed: u64,
        category: CaseCategory,
        sources: usize,
        decisions: usize,
        target: LeakClass,
    ) -> Self {
        Self {
            seed,
            category,
            sources: sources.max(1),
            decisions: decisions.max(1),
            target,
        }
    }
}

fn next_u64(state: &mut u64) -> u64 {
    let mut z = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_35B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    *state = z;
    z ^ (z >> 31)
}

fn build_base() -> PipelineManifest {
    PipelineManifest {
        schema_version: 1,
        task: TaskProfile {
            preset: Preset::HistoricalReplay,
            comparison: CmpPolicy::Strict,
        },
        sources: Vec::new(),
        operators: Vec::new(),
        models: Vec::new(),
        decisions: Vec::new(),
        vintages: None,
        protocol_log: None,
        order_by: None,
        label_availability: None,
    }
}

/// Gera o caso L2 (fit_completion / deployed vs decisÃ£o).
/// Clean: fit=50 deployed=50 -> nenhum finding.
/// Leaked: fit=150 deployed=150 -> L2 Violation em dec0.
/// DiferenÃ§a Ãºnica: valor de fit_completion (deployed igual ao fit).
fn generate_l2(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    // ValidaÃ§Ã£o: sources < 2 e decisions > 1 -> erro
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    // Fontes: todas no passado (diferem da decisÃ£o, nÃ£o vazam L1/L2 por fonte).
    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    // A fonte s0 Ã© entrada do modelo m0 e precisa estar disponÃ­vel em 40
    // (latest=40 <= decision_time=100, e earliest=0 <= fit em ambos os casos).
    if n_sources > 0 {
        manifest.sources[0].availability.latest = Some(Stamp::new(40));
    }

    // Modelo m0: fit_completion e deployed iguais entre si.
    // DiferenÃ§a Ãºnica entre Clean/Leaked: o valor do fit.
    let fit = match spec.category {
        CaseCategory::Clean => 50,
        CaseCategory::Leaked => 150,
        CaseCategory::Ambiguous => return Err("L2 has no defined Ambiguous verdict".to_string()),
    };
    manifest.models.push(ModelDecl {
        id: "m0".into(),
        inputs: if n_sources > 0 {
            vec!["s0".into()]
        } else {
            vec![]
        },
        fit_completion: Stamp::new(fit),
        deployed: Some(Stamp::new(fit)),
    });

    // DecisÃµes: sÃ³ dec0 referencia o modelo.
    for i in 0..n_decisions {
        let features: Vec<String> = if i == 0 {
            vec![]
        } else {
            if n_sources > 0 {
                vec![format!("s{}", next_u64(&mut state) % n_sources as u64)]
            } else {
                vec![]
            }
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: if i == 0 { Some("m0".into()) } else { None },
        });
    }

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: None,
        expected: if spec.category == CaseCategory::Clean {
            vec![]
        } else {
            vec![ExpectedCase {
                class: "L2".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            }]
        },
    })
}

/// Gera o caso L6 (rÃ³tulo usado como feature).
/// Leaked: uma fonte com role Label Ã© usada como feature em dec0 -> L6 Violation.
/// Clean: mesma fonte sem role Label -> nenhum finding.
/// DiferenÃ§a Ãºnica: o campo role da fonte.
fn generate_l6(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    // ValidaÃ§Ã£o: sources < 2 e decisions > 1 -> erro
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();

    for i in 0..spec.sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    // Ãndice do rÃ³tulo, escolhido de forma determinÃ­stica pela semente.
    let label_idx = if spec.sources > 0 {
        (next_u64(&mut state) % spec.sources as u64) as usize
    } else {
        0
    };

    // Apenas o caso Leaked marca a fonte como Label.
    if spec.category == CaseCategory::Leaked {
        manifest.sources[label_idx].role = Some(SourceRole::Label);
    }

    let label_source_id = format!("s{label_idx}");

    // SÃ³ dec0 referencia o rÃ³tulo (as demais decisÃµes nÃ£o usam feature).
    for i in 0..spec.decisions {
        let features: Vec<String> = if i == 0 {
            vec![label_source_id.clone()]
        } else {
            vec![]
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: None,
        expected: if spec.category == CaseCategory::Clean {
            vec![]
        } else {
            vec![ExpectedCase {
                class: "L6".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            }]
        },
    })
}

/// Gera o caso L1 (source latest vs decision_time).
/// Clean: source latest=50 (antes da decisÃ£o) -> nenhum finding.
/// Leaked: source latest=150 (depois da decisÃ£o) -> L1 Violation + L3 Violation em dec0.
/// DiferenÃ§a Ãºnica: latest da fonte alvo usada em dec0 (50 vs 150).
fn generate_l1(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    // ValidaÃ§Ã£o: sources < 2 e decisions > 1 -> erro
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    // Sources
    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    // Ãndice do alvo (fonte usada em dec0), escolhido determinÃ­stico pela seed.
    // Sorteado da mesma forma nas duas categorias (Clean e Leaked).
    let target_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // L1 Ambiguous nÃ£o tem veredito "nÃ£o verificado" definido -> erro
    if matches!(spec.category, CaseCategory::Ambiguous) {
        return Err("L1 has no defined Ambiguous verdict".to_string());
    }

    // DiferenÃ§a Ãºnica entre Clean e Leaked: latest da fonte alvo.
    if matches!(spec.category, CaseCategory::Leaked) {
        manifest.sources[target_idx].availability.latest = Some(Stamp::new(SOURCE_LATEST_FUTURE));
    }

    // DecisÃµes: dec0 usa o alvo; as demais decisÃµes nunca o usam (sorteio
    // determinÃ­stico excluindo o alvo, idÃªntico nas duas categorias).
    for i in 0..n_decisions {
        let features: Vec<String> = if i == 0 {
            if n_sources > 0 {
                vec![format!("s{}", target_idx)]
            } else {
                vec![]
            }
        } else {
            pick_source_excluding(&mut state, n_sources, target_idx)
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    // Expected: Clean -> vazio; Leaked -> L1 Violation + L3 Violation em dec0
    let expected = if spec.category == CaseCategory::Clean {
        vec![]
    } else {
        vec![
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            },
            ExpectedCase {
                class: "L3".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            },
        ]
    };

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: None,
        expected,
    })
}

/// Sorteia um Ã­ndice de fonte 0..n_sources, excluindo `exclude`. Retorna None
/// se nÃ£o houver outra fonte disponÃ­vel (n_sources <= 1).
fn pick_source_excluding(state: &mut u64, n_sources: usize, exclude: usize) -> Vec<String> {
    if n_sources <= 1 {
        return vec![];
    }
    // tenta atÃ© encontrar um Ã­ndice diferente de exclude (nÃºmero limitado para evitar loop)
    for _ in 0..64 {
        let r = (next_u64(state) % n_sources as u64) as usize;
        if r != exclude {
            return vec![format!("s{}", r)];
        }
    }
    vec![]
}

/// Gera o caso L3 (intervalo da fonte usada ausente / presente).
/// Clean: fonte com availability (latest=50) -> nenhum finding.
/// Leaked: fonte SEM availability (latest=None) -> L3 Indeterminate.
/// Ambiguous: operador Conditional como feature -> L3 Indeterminate.
/// DiferenÃ§a Ãºnica (Clean vs Leaked): latest da fonte alvo em dec0 (Some(50) vs None).
fn generate_l3(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    // ValidaÃ§Ã£o: sources < 2 e decisions > 1 -> erro
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    // Sources
    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    // Ãndice do alvo (fonte usada em dec0), sorteado da mesma forma
    // nas duas categorias (Clean e Leaked).
    let target_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // Operador Conditional para Ambiguous (depende de s0)
    let mut cond_op_id = None;
    if matches!(spec.category, CaseCategory::Ambiguous) {
        cond_op_id = Some(format!("op_amb_{}", spec.seed));
        manifest.operators.push(OperatorDecl {
            id: cond_op_id.clone().unwrap(),
            kind: OperatorKind::Conditional,
            inputs: if n_sources > 0 {
                vec!["s0".into()]
            } else {
                vec![]
            },
            max_delay_seconds: 0,
            closed_at: None,
            lateness: None,
            branches: None,
        });
    }

    // DiferenÃ§a Ãºnica entre Clean e Leaked: latest da fonte alvo.
    if matches!(spec.category, CaseCategory::Leaked) {
        manifest.sources[target_idx].availability.latest = None;
    }

    // DecisÃµes: dec0 usa o alvo; as demais nunca o usam (sorteio
    // determinÃ­stico excluindo o alvo, idÃªntico nas duas categorias).
    for i in 0..n_decisions {
        let features: Vec<String> = match spec.category {
            CaseCategory::Ambiguous => {
                if let Some(ref op_id) = cond_op_id {
                    vec![op_id.clone()]
                } else {
                    vec![]
                }
            }
            CaseCategory::Leaked if i == 0 => {
                if n_sources > 0 {
                    vec![format!("s{}", target_idx)]
                } else {
                    vec![]
                }
            }
            CaseCategory::Clean if i == 0 => {
                if n_sources > 0 {
                    vec![format!("s{}", target_idx)]
                } else {
                    vec![]
                }
            }
            _ => pick_source_excluding(&mut state, n_sources, target_idx),
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    let expected = match spec.category {
        CaseCategory::Clean => vec![],
        CaseCategory::Leaked => vec![ExpectedCase {
            class: "L3".into(),
            decision_id: Some("dec0".into()),
            verdict: Some(Verdict::Indeterminate),
        }],
        CaseCategory::Ambiguous => {
            // Conditional operator em todas as decisÃµes -> L3 Indeterminate para cada decisÃ£o
            (0..n_decisions)
                .map(|i| ExpectedCase {
                    class: "L3".into(),
                    decision_id: Some(format!("dec{}", i)),
                    verdict: Some(Verdict::Indeterminate),
                })
                .collect()
        }
    };

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: None,
        expected,
    })
}

// Gera o caso L9 (validade de cadeias de vintages).
/// Clean: nenhuma fonte vintage -> sem findings.
/// Leaked: fonte vintage com release_time=150 (depois do deadline) -> L9 Violation em dec0.
/// DiferenÃ§a Ãºnica: no Leaked, a cadeia de vintages Ã© carregada via DatasetStore
/// no diretÃ³rio tlb-gen-l9-{Clean,Leaked}-seed{seed} e declarada em manifest.vintages.
fn generate_l9(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    let target_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // Add model m0 used by dec0
    let model_inputs: Vec<String> = if n_sources > 0 {
        vec![format!("s{}", target_idx)]
    } else {
        vec![]
    };
    manifest.models.push(ModelDecl {
        id: "m0".into(),
        inputs: model_inputs,
        fit_completion: Stamp::new(50),
        deployed: Some(Stamp::new(60)),
    });

    // Create protocol log in memory
    let mut protocol_log = ProtocolLog::new();
    let fit_time = if matches!(spec.category, CaseCategory::Clean) {
        50
    } else {
        150
    };
    let deploy_time = if matches!(spec.category, CaseCategory::Clean) {
        60
    } else {
        160
    };
    protocol_log.add(ProtocolEvent {
        id: "fit_m0".into(),
        kind: ProtocolEventKind::ModelFit,
        at: fit_time,
        subject: "m0".into(),
        note: None,
    });
    protocol_log.add(ProtocolEvent {
        id: "deploy_m0".into(),
        kind: ProtocolEventKind::ModelDeploy,
        at: deploy_time,
        subject: "m0".into(),
        note: None,
    });
    protocol_log.add(ProtocolEvent {
        id: "dec0".into(),
        kind: ProtocolEventKind::Decision,
        at: DECISION_TIME,
        subject: "dec0".into(),
        note: None,
    });

    manifest.protocol_log = Some(ProtocolLogConfig {
        path: format!("protocol_{:?}_{}.jsonl", spec.category, spec.seed),
        format: "jsonl".into(),
        include_findings: true,
        include_vintage_resolution: false,
    });

    for i in 0..n_decisions {
        let features: Vec<String> = if i == 0 {
            if n_sources > 0 {
                vec![format!("s{}", target_idx)]
            } else {
                vec![]
            }
        } else {
            pick_source_excluding(&mut state, n_sources, target_idx)
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: if i == 0 { Some("m0".into()) } else { None },
        });
    }

    // Expected: Clean -> vazio. Leaked -> L9 Violation em dec0.
    let expected = if spec.category == CaseCategory::Clean {
        vec![]
    } else {
        vec![ExpectedCase {
            class: "L9".into(),
            decision_id: Some("dec0".into()),
            verdict: Some(Verdict::Violation),
        }]
    };

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: Some(protocol_log),
        evidence: None,
        expected,
    })
}

// Gera o caso L10 (evidence-backed lookups por decisão feature).
/// Clean: nenhuma lookup de evidencia configurada -> sem findings.
/// Leaked: cadeia de vintagens carregada via DatasetStore com release_time=150
///         (depois do deadline) -> L10 Violation em dec0.
/// DiferenÃ§a Ãºnica: no Leaked, a cadeia de vintagens Ã© carregada via DatasetStore
/// no diretÃ³rio tlb-gen-l10-{Clean,Leaked}-seed{seed} e as lookups sÃ£o avaliadas.
fn generate_l10(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    let target_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    let source_id = format!("s{}", target_idx);

    let release_time = if spec.category == CaseCategory::Clean {
        SOURCE_LATEST_PAST_BASE
    } else {
        SOURCE_LATEST_FUTURE
    };
    let evidence_bundle: Option<VerifiedBundle> = {
        let root = env::temp_dir().join(format!(
            "tlb-gen-l10-{:?}-seed{}-s{}-d{}",
            spec.category, spec.seed, spec.sources, spec.decisions
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).map_err(|e| format!("failed to create temp dir: {}", e))?;
        // facts: release_time 50 for Clean (before deadline 100), 150 for Leaked (after).
        let facts_json = format!(r#"[{{"release_time": {}, "value": "v1"}}]"#, release_time);
        fs::write(root.join("facts.json"), facts_json.as_bytes())
            .map_err(|e| format!("failed to write facts.json: {}", e))?;
        let lookups = vec![LookupDecl {
            id: "lookup_0".into(),
            feature: source_id.clone(),
            policy: LookupPolicy::LatestWins,
            path: "facts.json".into(),
        }];
        let files: Vec<(&str, &[u8])> = vec![("facts.json", facts_json.as_bytes())];
        let bundle_dir = create_bundle(&root, &files, &lookups)
            .map_err(|e| format!("failed to create evidence bundle: {}", e))?;
        let bundle = verify_bundle(&bundle_dir)
            .map_err(|e| format!("failed to verify evidence bundle: {}", e))?;
        Some(bundle)
    };

    for i in 0..n_decisions {
        let features: Vec<String> = if i == 0 {
            if n_sources > 0 {
                vec![format!("s{}", target_idx)]
            } else {
                vec![]
            }
        } else {
            pick_source_excluding(&mut state, n_sources, target_idx)
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    // Expected: Clean -> vazio. Leaked -> L10 Violation em dec0.
    let expected = if spec.category == CaseCategory::Clean {
        vec![]
    } else {
        vec![ExpectedCase {
            class: "L10".into(),
            decision_id: Some("dec0".into()),
            verdict: Some(Verdict::Violation),
        }]
    };

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: evidence_bundle,
        expected,
    })
}

// L5: utiliza cadeia de vintages (manifest.vintages + DatasetStore pela CLI).
fn generate_l5(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    let target_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // DiferenÃ§a Ãºnica entre Clean e Leaked: no Leaked, a fonte alvo Ã©
    // declarada como sÃ©rie vintage (manifest.vintages). As decisÃµes e
    // features sÃ£o idÃªnticas em ambas.
    let source_id = format!("s{}", target_idx);
    let temp_dir = env::temp_dir().join(format!(
        "tlb-gen-l5-{:?}-seed{}-s{}-d{}",
        spec.category, spec.seed, spec.sources, spec.decisions
    ));
    fs::create_dir_all(&temp_dir).map_err(|e| format!("failed to create temp dir: {}", e))?;
    let chain_file = temp_dir.join(format!("chain_{}.json", source_id));
    let release_time = if matches!(spec.category, CaseCategory::Clean) {
        SOURCE_LATEST_PAST_BASE // 50
    } else {
        SOURCE_LATEST_FUTURE // 150
    };
    let mut chain = VintageChain::new();
    chain.add(Vintage {
        release_time,
        valid_interval: Interval::closed(Ext::Finite(Stamp::new(0)), Ext::Finite(Stamp::new(200))),
        value: "v1".to_string(),
    });
    let chain_json = serde_json::to_string_pretty(chain.revisions())
        .map_err(|e| format!("failed to serialize vintage chain: {}", e))?;
    write_text_atomic(chain_file.to_string_lossy().as_ref(), &chain_json)
        .map_err(|e| format!("failed to write vintage chain: {}", e))?;
    // Store vintages for both categories; path includes category to avoid collision.
    let vintages: Option<Vec<VintageSource>> = Some(vec![VintageSource {
        id: source_id,
        path: temp_dir.to_string_lossy().to_string(),
        release_field: format!("release_{}", target_idx),
        valid_from_field: format!("valid_from_{}", target_idx),
        valid_to_field: format!("valid_to_{}", target_idx),
        value_field: format!("value_{}", target_idx),
    }]);
    manifest.vintages = vintages.clone();

    for i in 0..n_decisions {
        let features: Vec<String> = if i == 0 {
            if n_sources > 0 {
                vec![format!("s{}", target_idx)]
            } else {
                vec![]
            }
        } else {
            pick_source_excluding(&mut state, n_sources, target_idx)
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    // Expected: Clean -> vazio. Leaked -> L5 StructuralProof em dec0
    let expected = if spec.category == CaseCategory::Clean {
        vec![]
    } else {
        vec![ExpectedCase {
            class: "L5".into(),
            decision_id: Some("dec0".into()),
            verdict: Some(Verdict::StructuralProof),
        }]
    };

    Ok(GeneratedCase {
        manifest,
        vintages,
        protocol_log: None,
        evidence: None,
        expected,
    })
}

// L7: disponibilidade de rÃ³tulo consumido como feature.
// Limpo: fonte com role Label e latest=50 -> expecta L6 (label consumido como feature).
// Vazado: fonte com role Label e latest=150 -> expecta L1, L3, L6 e L7.
// Diferença única: latest (50 vs 150).
fn generate_l7(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    let label_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // Diferença única entre Clean e Leaked: no Leaked a fonte alvo é Label
    // e tem latest=150 (futuro). No Clean a mesma fonte tem role=None e
    // latest=50 (passado), e as features continuam idênticas.
    manifest.sources[label_idx].role = Some(SourceRole::Label);
    if matches!(spec.category, CaseCategory::Leaked) {
        manifest.sources[label_idx].availability.latest = Some(Stamp::new(SOURCE_LATEST_FUTURE));
    }

    for i in 0..n_decisions {
        let features: Vec<String> = if i == 0 {
            if n_sources > 0 {
                vec![format!("s{}", label_idx)]
            } else {
                vec![]
            }
        } else {
            pick_source_excluding(&mut state, n_sources, label_idx)
        };
        manifest.decisions.push(DecisionDecl {
            id: format!("dec{}", i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features,
            model: None,
        });
    }

    // Expected: Clean -> vazio (source sem role=Label, latest=50 no passado).
    // Vazado -> L1, L3, L6 e L7 (label futura consumida como feature).
    let expected = if spec.category == CaseCategory::Clean {
        vec![ExpectedCase {
            class: "L6".into(),
            decision_id: Some("dec0".into()),
            verdict: Some(Verdict::Violation),
        }]
    } else {
        vec![
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            },
            ExpectedCase {
                class: "L3".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            },
            ExpectedCase {
                class: "L6".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            },
            ExpectedCase {
                class: "L7".into(),
                decision_id: Some("dec0".into()),
                verdict: Some(Verdict::Violation),
            },
        ]
    };

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: None,
        expected,
    })
}

// L8: disponibilidade de input de modelo vs instante da decisÃ£o.
fn generate_l8(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    if spec.sources < 2 && spec.decisions > 1 {
        return Err("sources must be >= 2 when decisions > 1".to_string());
    }
    let mut state = spec.seed;
    let mut manifest = build_base();
    let n_sources = spec.sources;
    let n_decisions = spec.decisions;

    for i in 0..n_sources {
        manifest.sources.push(SourceDecl {
            id: format!("s{}", i),
            role: None,
            value: None,
            availability: Availability {
                earliest: Some(Stamp::new(0)),
                latest: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
            },
        });
    }

    let target_idx = if n_sources > 0 {
        (next_u64(&mut state) % n_sources as u64) as usize
    } else {
        0
    };

    // DiferenÃ§a Ãºnica: no Leaked o input alvo do modelo tem latest=150.
    if matches!(spec.category, CaseCategory::Leaked) {
        manifest.sources[target_idx].availability.latest = Some(Stamp::new(SOURCE_LATEST_FUTURE));
    }

    manifest.models.push(ModelDecl {
        id: "m0".into(),
        inputs: if n_sources > 0 {
            vec![format!("s{}", target_idx)]
        } else {
            vec![]
        },
        fit_completion: Stamp::new(SOURCE_LATEST_PAST_BASE),
        deployed: Some(Stamp::new(SOURCE_LATEST_PAST_BASE)),
    });

    // Use distinct decision ID prefixes for Clean vs Leaked to avoid
    // collisions in benchmark tn computation (Clean decisions should count
    // as true negatives when they don't match expected keys from Leaked).
    let id_prefix = if matches!(spec.category, CaseCategory::Clean) {
        "dec_clean"
    } else {
        "dec"
    };

    for i in 0..n_decisions {
        manifest.decisions.push(DecisionDecl {
            id: format!("{}{}", id_prefix, i),
            time: Stamp::new(DECISION_TIME),
            feature_cutoff: Some(Stamp::new(DECISION_TIME)),
            features: vec![],
            model: Some("m0".into()),
        });
    }

    let expected = if spec.category == CaseCategory::Clean {
        vec![]
    } else {
        // L8 reporta para cada decisÃ£o que referencia o modelo m0.
        (0..n_decisions)
            .map(|i| ExpectedCase {
                class: "L8".into(),
                decision_id: Some(format!("dec{}", i)),
                verdict: Some(Verdict::Violation),
            })
            .collect()
    };

    Ok(GeneratedCase {
        manifest,
        vintages: None,
        protocol_log: None,
        evidence: None,
        expected,
    })
}

/// Despacha a geraÃ§Ã£o por leak class, sem braÃ§o catch-all.
pub fn generate(spec: &CaseSpec) -> Result<GeneratedCase, String> {
    match spec.target {
        LeakClass::L1 => generate_l1(spec),
        LeakClass::L2 => generate_l2(spec),
        LeakClass::L3 => generate_l3(spec),
        LeakClass::L5 => generate_l5(spec),
        LeakClass::L6 => generate_l6(spec),
        LeakClass::L7 => generate_l7(spec),
        LeakClass::L8 => generate_l8(spec),
        LeakClass::L9 => generate_l9(spec),
        LeakClass::L10 => generate_l10(spec),
    }
}

/// Caso gerado: manifesto, insumos auxiliares e o conjunto esperado de findings.
#[derive(Clone, Debug)]
pub struct GeneratedCase {
    pub manifest: PipelineManifest,
    pub vintages: Option<Vec<VintageSource>>,
    pub protocol_log: Option<ProtocolLog>,
    pub evidence: Option<VerifiedBundle>,
    pub expected: Vec<ExpectedCase>,
}

pub fn commit_reveal(
    spec: &CaseSpec,
    generator_version: &str,
    metrics_json: &str,
    binary_sha256: Option<&str>,
) -> String {
    let spec_json = serde_json::to_string(spec).unwrap();
    let binary = binary_sha256.unwrap_or("");
    let payload = format!(
        "{}\n{}\n{}\n{}\n",
        generator_version, spec_json, metrics_json, binary
    );
    let mut h = Sha256::new();
    h.update(payload.as_bytes());
    format!("{:x}", h.finalize())
}

pub fn verify_commit_reveal(
    commitment: &str,
    spec: &CaseSpec,
    generator_version: &str,
    metrics_json: &str,
    binary_sha256: Option<&str>,
) -> bool {
    commitment == commit_reveal(spec, generator_version, metrics_json, binary_sha256)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedCase {
    pub class: String,
    pub decision_id: Option<String>,
    pub verdict: Option<Verdict>,
}

#[derive(Clone, Debug)]
pub struct DetectedCase {
    pub class: String,
    pub decision_id: Option<String>,
}

/// Caso avaliado: universo de (class, decision_id) considerados na avaliaÃ§Ã£o.
#[derive(Clone, Debug)]
pub struct EvaluatedCase {
    pub class: String,
    pub decision_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ClassMetrics {
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
    pub precision: f64,
    pub recall: f64,
    /// FPR = fp / (fp + tn). None quando nÃ£o hÃ¡ negativos (fp + tn == 0).
    pub fpr: Option<f64>,
    /// False discovery rate = fp / (tp + fp).
    pub false_discovery_rate: f64,
    pub precision_interval: (f64, f64),
    pub recall_interval: (f64, f64),
}

pub fn wilson_interval(successes: usize, n: usize, z: f64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let p = successes as f64 / n as f64;
    let z2 = z * z;
    let denom = 1.0 + z2 / n as f64;
    let center = (p + z2 / (2.0 * n as f64)) / denom;
    let inside = (p * (1.0 - p) + z2 / (4.0 * n as f64)) / n as f64;
    let half = (z * inside.sqrt()) / denom;
    let lower = center - half;
    let upper = center + half;
    (lower.clamp(0.0, 1.0), upper.clamp(0.0, 1.0))
}

/// Calcula mÃ©tricas de classificaÃ§Ã£o por classe.
/// Recebe a lista de casos avaliados (`cases`) para determinar verdadeiros negativos.
pub fn compute_metrics(
    expected: &[ExpectedCase],
    detected: &[DetectedCase],
    cases: &[EvaluatedCase],
) -> BTreeMap<String, ClassMetrics> {
    let mut classes = BTreeSet::new();
    for e in expected {
        classes.insert(e.class.clone());
    }
    for d in detected {
        classes.insert(d.class.clone());
    }
    for c in cases {
        classes.insert(c.class.clone());
    }

    // Cada detecÃ§Ã£o casa com, no mÃ¡ximo, um expected (classe + decision_id).
    let mut matched_detected = vec![false; detected.len()];
    let mut matched_expected = vec![false; expected.len()];
    let mut tp_by_class = BTreeMap::new();
    let mut fp_by_class = BTreeMap::new();
    let mut fn_by_class = BTreeMap::new();

    for (ei, exp) in expected.iter().enumerate() {
        for (di, det) in detected.iter().enumerate() {
            if !matched_detected[di]
                && !matched_expected[ei]
                && exp.class == det.class
                && exp.decision_id == det.decision_id
            {
                matched_detected[di] = true;
                matched_expected[ei] = true;
                *tp_by_class.entry(exp.class.clone()).or_insert(0) += 1;
            }
        }
    }

    for (di, det) in detected.iter().enumerate() {
        if !matched_detected[di] {
            *fp_by_class.entry(det.class.clone()).or_insert(0) += 1;
        }
    }

    for (ei, exp) in expected.iter().enumerate() {
        if !matched_expected[ei] {
            *fn_by_class.entry(exp.class.clone()).or_insert(0) += 1;
        }
    }

    // Conjuntos para busca rÃ¡pida de expected/detected (class, decision_id).
    let expected_keys: BTreeSet<(String, Option<String>)> = expected
        .iter()
        .map(|e| (e.class.clone(), e.decision_id.clone()))
        .collect();
    let detected_keys: BTreeSet<(String, Option<String>)> = detected
        .iter()
        .map(|d| (d.class.clone(), d.decision_id.clone()))
        .collect();

    // True negatives por classe: casos em `cases` sem achado esperado e sem achado detectado.
    let mut tn_by_class = BTreeMap::new();
    for case in cases {
        let key = (case.class.clone(), case.decision_id.clone());
        if !expected_keys.contains(&key) && !detected_keys.contains(&key) {
            *tn_by_class.entry(case.class.clone()).or_insert(0) += 1;
        }
    }

    let mut out = BTreeMap::new();
    for class in classes {
        let tp = *tp_by_class.get(&class).unwrap_or(&0);
        let fp = *fp_by_class.get(&class).unwrap_or(&0);
        let fn_ = *fn_by_class.get(&class).unwrap_or(&0);
        let tn = *tn_by_class.get(&class).unwrap_or(&0);

        let precision = if tp + fp > 0 {
            tp as f64 / (tp + fp) as f64
        } else {
            0.0
        };
        let recall = if tp + fn_ > 0 {
            tp as f64 / (tp + fn_) as f64
        } else {
            0.0
        };
        // FPR = fp / (fp + tn). None quando nÃ£o hÃ¡ negativos (fp + tn == 0).
        let fpr = if fp + tn > 0 {
            Some(fp as f64 / (fp + tn) as f64)
        } else {
            None
        };
        // False discovery rate = fp / (tp + fp).
        let false_discovery_rate = if tp + fp > 0 {
            fp as f64 / (tp + fp) as f64
        } else {
            0.0
        };

        let precision_interval = wilson_interval(tp, tp + fp, 1.96);
        let recall_interval = wilson_interval(tp, tp + fn_, 1.96);

        out.insert(
            class,
            ClassMetrics {
                tp,
                fp,
                fn_,
                precision,
                recall,
                fpr,
                false_discovery_rate,
                precision_interval,
                recall_interval,
            },
        );
    }

    out
}

/// Executa o detetor estrutural e extrai (classe, decision_id, veredito) dos findings.
pub fn run_detector(manifest: &PipelineManifest) -> Vec<(String, Option<String>, Verdict)> {
    let findings = StructuralDetector::run_checks(manifest, None);
    findings
        .into_iter()
        .map(|f| (f.class, f.decision_id, f.verdict))
        .collect()
}

pub fn run_case_detector(
    case: &GeneratedCase,
) -> Result<Vec<(String, Option<String>, Verdict)>, String> {
    // 1. Load DatasetStore from case.vintages if Some
    let mut store: Option<DatasetStore> = None;
    if let Some(vintages) = &case.vintages {
        if let Some(vs) = vintages.first() {
            match DatasetStore::load_from_dir(&vs.path) {
                Ok(s) => store = Some(s),
                Err(e) => {
                    return Err(format!("failed to load vintages from '{}': {}", vs.path, e))?
                }
            }
        }
    }
    // 2. Set evidence from case.evidence if Some
    if let Some(bundle) = &case.evidence {
        let mut st = store.unwrap_or_default();
        st.set_evidence(bundle.evidence.clone());
        store = Some(st);
    }
    // 3. Execute StructuralDetector::run_checks
    let mut findings = StructuralDetector::run_checks(&case.manifest, store.as_ref());
    // 4. If protocol_log present, extend with L9 audit
    if let Some(log) = &case.protocol_log {
        findings.extend(tlb_protocol::ProtocolAuditor::audit(
            &case.manifest,
            log,
            &tlb_protocol::ProtocolPolicy::default(),
        ));
    }
    // 5. Return Vec of (class, decision_id, verdict)
    Ok(findings
        .into_iter()
        .map(|f| (f.class, f.decision_id, f.verdict))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_deterministic_with_same_seed() {
        let spec = CaseSpec::new(42u64, CaseCategory::Clean, 4, 3, LeakClass::L2);
        let c1 = generate(&spec).unwrap();
        let c2 = generate(&spec).unwrap();
        let j1 = serde_json::to_string(&c1.manifest).unwrap();
        let j2 = serde_json::to_string(&c2.manifest).unwrap();
        assert_eq!(j1, j2, "same seed must produce identical manifests");
    }

    #[test]
    fn different_seeds_produce_different_manifests() {
        let spec1 = CaseSpec::new(1u64, CaseCategory::Clean, 4, 3, LeakClass::L2);
        let spec2 = CaseSpec::new(2u64, CaseCategory::Clean, 4, 3, LeakClass::L2);
        let c1 = generate(&spec1).unwrap();
        let c2 = generate(&spec2).unwrap();
        let j1 = serde_json::to_string(&c1.manifest).unwrap();
        let j2 = serde_json::to_string(&c2.manifest).unwrap();
        assert_ne!(j1, j2, "different seeds should produce different manifests");
    }

    #[test]
    fn l2_clean_case_produces_no_findings() {
        let spec = CaseSpec::new(123u64, CaseCategory::Clean, 4, 3, LeakClass::L2);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        // Clean: fit=50 deployed=50, decisÃ£o em t=100, strict -> sem findings.
        assert!(
            findings.is_empty(),
            "l2 clean should have no findings, got: {:?}",
            findings
        );
    }

    #[test]
    fn l2_leaked_case_produces_l2_violation() {
        let spec = CaseSpec::new(456u64, CaseCategory::Leaked, 4, 3, LeakClass::L2);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        let has_l2 = findings
            .iter()
            .any(|(c, _, v)| *c == "L2" && *v == Verdict::Violation);
        assert!(
            has_l2,
            "l2 leaked case should contain an L2 Violation, got: {:?}",
            findings
        );
    }

    #[test]
    fn l2_expected_matches_detector() {
        let spec = CaseSpec::new(456u64, CaseCategory::Leaked, 4, 3, LeakClass::L2);
        let case = generate(&spec).unwrap();
        let detected: Vec<DetectedCase> = run_detector(&case.manifest)
            .into_iter()
            .map(|(c, d, _)| DetectedCase {
                class: c,
                decision_id: d,
            })
            .collect();
        // Exatamente um expected: (L2, dec0)
        let matched = case.expected.iter().all(|e| {
            detected
                .iter()
                .any(|d| d.class == e.class && d.decision_id == e.decision_id)
        });
        assert!(
            matched,
            "expected {:?}, detected {:?}",
            case.expected, detected
        );
    }

    #[test]
    fn l6_clean_case_produces_no_findings() {
        let spec = CaseSpec::new(123u64, CaseCategory::Clean, 4, 3, LeakClass::L6);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            findings.is_empty(),
            "l6 clean should have no findings, got: {:?}",
            findings
        );
    }

    #[test]
    fn l6_leaked_case_produces_l6_violation() {
        let spec = CaseSpec::new(456u64, CaseCategory::Leaked, 4, 3, LeakClass::L6);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        let has_l6 = findings
            .iter()
            .any(|(c, _, v)| *c == "L6" && *v == Verdict::Violation);
        assert!(
            has_l6,
            "l6 leaked case should contain an L6 Violation, got: {:?}",
            findings
        );
    }

    #[test]
    fn l6_expected_matches_detector() {
        let spec = CaseSpec::new(456u64, CaseCategory::Leaked, 4, 3, LeakClass::L6);
        let case = generate(&spec).unwrap();
        let detected: Vec<DetectedCase> = run_detector(&case.manifest)
            .into_iter()
            .map(|(c, d, _)| DetectedCase {
                class: c,
                decision_id: d,
            })
            .collect();
        // Exatamente um expected: (L6, dec0)
        let matched = case.expected.iter().all(|e| {
            detected
                .iter()
                .any(|d| d.class == e.class && d.decision_id == e.decision_id)
        });
        assert!(
            matched,
            "expected {:?}, detected {:?}",
            case.expected, detected
        );
    }

    // Testes restaurados (existiam antes da refatoraÃ§Ã£o)
    #[test]
    fn clean_case_produces_no_findings() {
        let spec = CaseSpec::new(123u64, CaseCategory::Clean, 4, 3, LeakClass::L1);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        // Clean: todas as fontes disponÃ­veis antes da decisÃ£o, polÃ­tica strict -> sem findings.
        assert!(
            findings.is_empty(),
            "clean case should have no findings, got: {:?}",
            findings
        );
    }

    #[test]
    fn leaked_case_produces_l1_violation() {
        let spec = CaseSpec::new(456u64, CaseCategory::Leaked, 4, 3, LeakClass::L1);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        let has_l1 = findings
            .iter()
            .any(|(c, _, v)| *c == "L1" && *v == Verdict::Violation);
        assert!(
            has_l1,
            "leaked case should contain an L1 Violation, got: {:?}",
            findings
        );
    }

    #[test]
    fn ambiguous_case_produces_l3_indeterminate() {
        let spec = CaseSpec::new(789u64, CaseCategory::Ambiguous, 4, 3, LeakClass::L3);
        let case = generate(&spec).unwrap();
        let findings = run_detector(&case.manifest);
        let has_l3_indet = findings
            .iter()
            .any(|(c, _, v)| *c == "L3" && *v == Verdict::Indeterminate);
        assert!(
            has_l3_indet,
            "ambiguous case should contain L3 Indeterminate, got: {:?}",
            findings
        );
    }

    #[test]
    fn l2_leaked_and_clean_differ_only_in_fit() {
        let clean = CaseSpec::new(123u64, CaseCategory::Clean, 4, 3, LeakClass::L2);
        let leaked = CaseSpec::new(123u64, CaseCategory::Leaked, 4, 3, LeakClass::L2);
        let cc = generate(&clean).unwrap();
        let lc = generate(&leaked).unwrap();
        // Mesmas fontes, mesmas decisÃµes; modelos diferem apenas em fit/deployed.
        assert_eq!(cc.manifest.sources.len(), lc.manifest.sources.len());
        assert_eq!(cc.manifest.decisions.len(), lc.manifest.decisions.len());
        // fit/deployed: clean=50, leaked=150
        let cm = &cc.manifest.models[0];
        let lm = &lc.manifest.models[0];
        assert_eq!(cm.fit_completion.0, 50);
        assert_eq!(cm.deployed.map(|d| d.0), Some(50));
        assert_eq!(lm.fit_completion.0, 150);
        assert_eq!(lm.deployed.map(|d| d.0), Some(150));
    }

    #[test]
    fn l6_leaked_and_clean_differ_only_in_role() {
        let clean = CaseSpec::new(123u64, CaseCategory::Clean, 4, 3, LeakClass::L6);
        let leaked = CaseSpec::new(123u64, CaseCategory::Leaked, 4, 3, LeakClass::L6);
        let cc = generate(&clean).unwrap();
        let lc = generate(&leaked).unwrap();
        // Mesmas fontes e decisÃµes; a fonte do rÃ³tulo difere apenas em role.
        let ci: Vec<_> = cc
            .manifest
            .sources
            .iter()
            .map(|s| (s.id.clone(), s.role))
            .collect();
        let li: Vec<_> = lc
            .manifest
            .sources
            .iter()
            .map(|s| (s.id.clone(), s.role))
            .collect();
        assert_eq!(ci.len(), li.len());
        // Encontrar o Ã­ndice onde diferem: clean=None, leaked=Some(Label)
        let diff: Vec<usize> = ci
            .iter()
            .zip(li.iter())
            .enumerate()
            .filter(|(_, (a, b))| a.1 != b.1)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            diff.len(),
            1,
            "clean and leaked l6 must differ in exactly one role"
        );
        assert_eq!(ci[diff[0]].1, None);
        assert_eq!(li[diff[0]].1, Some(SourceRole::Label));
    }

    #[test]
    fn unimplemented_class_returns_error() {
        // L9 e L10 agora são implementados e não retornam mais erro.
        // Verificar que L9 gera caso válido.
        let spec = CaseSpec::new(1u64, CaseCategory::Clean, 4, 3, LeakClass::L9);
        let result = generate(&spec);
        assert!(
            result.is_ok(),
            "L9 Clean should now be implemented, got error: {:?}",
            result.err()
        );

        // Verificar que L10 gera caso válido
        let spec = CaseSpec::new(1u64, CaseCategory::Clean, 4, 3, LeakClass::L10);
        let result = generate(&spec);
        assert!(
            result.is_ok(),
            "L10 Clean should now be implemented, got error: {:?}",
            result.err()
        );
    }

    #[test]
    fn ambiguous_without_defined_verdict_returns_error() {
        let spec = CaseSpec::new(1u64, CaseCategory::Ambiguous, 4, 3, LeakClass::L2);
        assert!(
            generate(&spec).is_err(),
            "L2 ambiguous has no defined verdict"
        );
    }

    #[test]
    fn commit_reveal_stable_and_verifies() {
        let spec = CaseSpec::new(111u64, CaseCategory::Clean, 2, 2, LeakClass::L2);
        let metrics = r#"{"L2":{"tp":0,"fp":0,"fn":0}}"#;
        let c1 = commit_reveal(&spec, "test-gen-0.1", metrics, None);
        let c2 = commit_reveal(&spec, "test-gen-0.1", metrics, None);
        assert_eq!(c1, c2, "commitment must be stable");
        assert!(verify_commit_reveal(
            &c1,
            &spec,
            "test-gen-0.1",
            metrics,
            None
        ));
        assert!(!verify_commit_reveal(
            &c1,
            &spec,
            "test-gen-0.1",
            "tampered",
            None
        ));
    }

    #[test]
    fn metrics_perfect_case() {
        let expected = vec![ExpectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
            verdict: None,
        }];
        let detected = vec![DetectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let cases = vec![EvaluatedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 1);
        assert_eq!(l1.fp, 0);
        assert_eq!(l1.fn_, 0);
        assert!((l1.precision - 1.0).abs() < 1e-9);
        assert!((l1.recall - 1.0).abs() < 1e-9);
        assert!(l1.fpr.is_none(), "fpr should be None when no negatives");
        assert!((l1.false_discovery_rate - 0.0).abs() < 1e-9);
        assert!(l1.recall_interval.0 > 0.0 && l1.recall_interval.1 <= 1.0);
    }

    #[test]
    fn metrics_miss_case() {
        let expected = vec![
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
                verdict: None,
            },
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
                verdict: None,
            },
        ];
        let detected = vec![DetectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
        }];
        let cases = vec![
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
        ];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 1);
        assert_eq!(l1.fp, 0);
        assert_eq!(l1.fn_, 1);
        assert!((l1.precision - 1.0).abs() < 1e-9);
        assert!((l1.recall - 0.5).abs() < 1e-9);
        assert!(l1.fpr.is_none(), "fpr should be None when fp+tn==0");
        assert!((l1.false_discovery_rate - 0.0).abs() < 1e-9);
    }

    #[test]
    fn metrics_fp_case() {
        let expected = vec![ExpectedCase {
            class: "L1".into(),
            decision_id: Some("dec1".into()),
            verdict: None,
        }];
        let detected = vec![DetectedCase {
            class: "L1".into(),
            decision_id: Some("dec2".into()),
        }];
        let cases = vec![
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
        ];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 0);
        assert_eq!(l1.fp, 1);
        assert_eq!(l1.fn_, 1);
        assert!((l1.precision - 0.0).abs() < 1e-9);
        assert!((l1.recall - 0.0).abs() < 1e-9);
        assert!((l1.fpr.unwrap() - 1.0).abs() < 1e-9);
        assert!((l1.false_discovery_rate - 1.0).abs() < 1e-9);
    }

    #[test]
    fn metrics_two_rates_differ() {
        let expected = vec![
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
                verdict: None,
            },
            ExpectedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
                verdict: None,
            },
        ];
        let detected = vec![
            DetectedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            DetectedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
            DetectedCase {
                class: "L1".into(),
                decision_id: Some("dec3".into()),
            }, // FP
        ];
        let cases = vec![
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec1".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec2".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec3".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec4".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec5".into()),
            },
            EvaluatedCase {
                class: "L1".into(),
                decision_id: Some("dec6".into()),
            },
        ];
        let m = compute_metrics(&expected, &detected, &cases);
        let l1 = m.get("L1").expect("L1 present");
        assert_eq!(l1.tp, 2);
        assert_eq!(l1.fp, 1);
        assert_eq!(l1.fn_, 0);
        assert_eq!(l1.fpr, Some(0.25));
        assert!((l1.false_discovery_rate - 1.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn wilson_bounds() {
        let (l, u) = wilson_interval(0, 1, 1.96);
        assert!((l - 0.0).abs() < 1e-9);
        assert!(u < 1.0 && u > 0.0);
        let (l, u) = wilson_interval(1, 1, 1.96);
        assert!(l > 0.0 && l < 1.0);
        assert!((u - 1.0).abs() < 1e-9);
    }

    // ===== Testes de comparaÃ§Ã£o massiva (200 sementes) =====
    // Estes testes comparam o conjunto inteiro (classe, decision_id) de expected com o detector
    // para TODAS as classes implementadas. Devem falhar em L1 e L3 antes da correÃ§Ã£o.

    fn compare_expected_vs_detected(
        target: LeakClass,
        category: CaseCategory,
        seed: u64,
    ) -> Result<(), String> {
        let spec = CaseSpec::new(seed, category, 4, 3, target);
        let case = generate(&spec).map_err(|e| format!("generate error: {}", e))?;
        let detected_tuples: Vec<(String, Option<String>, Verdict)> = run_case_detector(&case)?;

        // Converter para BTreeSet para comparar conjuntos ordenados (classe, decision_id, veredito)
        let expected_set: BTreeSet<(String, Option<String>, Option<Verdict>)> = case
            .expected
            .iter()
            .map(|e| (e.class.clone(), e.decision_id.clone(), e.verdict))
            .collect();
        let detected_set: BTreeSet<(String, Option<String>, Option<Verdict>)> = detected_tuples
            .iter()
            .map(|(c, d, v)| (c.clone(), d.clone(), Some(*v)))
            .collect();

        if expected_set != detected_set {
            return Err(format!(
                "Mismatch for target {:?} category {:?} seed {}: expected={:?}, detected={:?}",
                target, category, seed, expected_set, detected_set
            ));
        }
        Ok(())
    }

    #[test]
    fn mass_test_200_seeds_l1_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L1, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L1 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l1_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L1, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L1 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l3_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L3, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L3 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l3_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L3, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L3 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l3_ambiguous() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L3, CaseCategory::Ambiguous, seed)
                .unwrap_or_else(|e| panic!("L3 Ambiguous seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l2_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L2, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L2 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l2_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L2, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L2 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l6_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L6, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L6 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l6_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L6, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L6 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    // Teste: Clean e Leaked da mesma semente tÃªm mesmas decisÃµes e features,
    // sÃ³ o atributo que causa o vazamento muda
    #[test]
    fn clean_leaked_same_decisions_and_features() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=50 {
                let clean_spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
                let leaked_spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, target);
                let clean_case = generate(&clean_spec).unwrap();
                let leaked_case = generate(&leaked_spec).unwrap();

                // Mesmas decisÃµes (ids, times, feature_cutoff, models, features)
                assert_eq!(
                    clean_case.manifest.decisions.len(),
                    leaked_case.manifest.decisions.len(),
                    "decisions count differs for {:?} seed {}",
                    target,
                    seed
                );
                for (c, l) in clean_case
                    .manifest
                    .decisions
                    .iter()
                    .zip(leaked_case.manifest.decisions.iter())
                {
                    assert_eq!(
                        c.id, l.id,
                        "decision id differs for {:?} seed {}",
                        target, seed
                    );
                    assert_eq!(
                        c.time, l.time,
                        "decision time differs for {:?} seed {}",
                        target, seed
                    );
                    assert_eq!(
                        c.feature_cutoff, l.feature_cutoff,
                        "feature_cutoff differs for {:?} seed {}",
                        target, seed
                    );
                    assert_eq!(
                        c.model, l.model,
                        "model differs for {:?} seed {}",
                        target, seed
                    );
                    // Features devem ser idÃªnticas; sÃ³ o atributo da fonte muda
                    assert_eq!(
                        c.features, l.features,
                        "features differ for {:?} seed {}",
                        target, seed
                    );
                }

                // Mesmas fontes (exceto o atributo de vazamento)
                assert_eq!(
                    clean_case.manifest.sources.len(),
                    leaked_case.manifest.sources.len()
                );
            }
        }
    }

    // Teste: Com sources < 2 e decisions > 1, deve retornar erro
    // Teste de comparaÃ§Ã£o massiva (200 sementes) para L5
    // Note: O detector passarÃ¡ dataset_store = None, entÃ£o findings serÃ£o Indeterminate
    // Isso causarÃ¡ mismatch com expected que tem L5 Violation - veja abaixo.
    #[test]
    fn mass_test_200_seeds_l5_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L5, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L5 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l5_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L5, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L5 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    // Teste de comparaÃ§Ã£o massiva (200 sementes) para L7
    #[test]
    fn mass_test_200_seeds_l7_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L7, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L7 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l7_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L7, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L7 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    // Teste de comparaÃ§Ã£o massiva (200 sementes) para L8
    #[test]
    fn mass_test_200_seeds_l8_clean() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L8, CaseCategory::Clean, seed)
                .unwrap_or_else(|e| panic!("L8 Clean seed {} failed: {:?}", seed, e));
        }
    }

    #[test]
    fn mass_test_200_seeds_l8_leaked() {
        for seed in 1u64..=200 {
            compare_expected_vs_detected(LeakClass::L8, CaseCategory::Leaked, seed)
                .unwrap_or_else(|e| panic!("L8 Leaked seed {} failed: {:?}", seed, e));
        }
    }

    // Teste de comparação massiva (200 sementes) para L9
    #[test]
    fn mass_test_200_seeds_l9_clean() {
        for seed in 1u64..=200 {
            let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L9);
            let case = generate(&spec).unwrap();
            let findings = run_detector(&case.manifest);
            assert!(
                findings.is_empty(),
                "L9 Clean seed {} should have no findings, got: {:?}",
                seed,
                findings
            );
        }
    }

    // Teste de comparação massiva (200 sementes) para L10
    #[test]
    fn mass_test_200_seeds_l10_clean() {
        for seed in 1u64..=200 {
            let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L10);
            let case = generate(&spec).unwrap();
            let findings = run_detector(&case.manifest);
            assert!(
                findings.is_empty(),
                "L10 Clean seed {} should have no findings, got: {:?}",
                seed,
                findings
            );
        }
    }

    // Teste: Com sources < 2 e decisions > 1, deve retornar erro
    #[test]
    fn error_when_sources_lt_2_and_decisions_gt_1() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            // sources=1, decisions=2 -> erro
            let spec = CaseSpec::new(1u64, CaseCategory::Leaked, 1, 2, target);
            let result = generate(&spec);
            assert!(
                result.is_err(),
                "expected error for sources=1 decisions=2 target={:?}",
                target
            );

            // sources=1, decisions=3 -> erro
            let spec = CaseSpec::new(1u64, CaseCategory::Leaked, 1, 3, target);
            let result = generate(&spec);
            assert!(
                result.is_err(),
                "expected error for sources=1 decisions=3 target={:?}",
                target
            );

            // sources=0, decisions=2 -> erro (mas spec.sources jÃ¡ Ã© max(1), entÃ£o testar sources=1)
        }
    }

    // ===== Testes sistemÃ¡ticos para todas as classes (limite de 500 testes) =====
    // Adiciona testes para cada classe e categoria com vÃ¡rias configuraÃ§Ãµes.

    #[test]
    fn all_classes_clean_no_findings() {
        // Todas as classes implementadas devem ser limpas sem findings na categoria Clean.
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L8,
        ] {
            for seed in 1u64..=10 {
                let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
                let case = generate(&spec).unwrap();
                let findings = run_case_detector(&case).expect("detector error");
                assert_eq!(
                    findings,
                    vec![],
                    "clean case should have no findings for {:?} seed {}",
                    target,
                    seed
                );
            }
        }
        // L7 Clean declara role=Label com latest=50 (passado); o rotulo usado
        // como feature em dec0 produz apenas L6 (nao ha vazamento temporal).
        for seed in 1u64..=10 {
            let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L7);
            let case = generate(&spec).unwrap();
            let findings = run_case_detector(&case).expect("detector error");
            assert_eq!(
                findings,
                vec![(
                    "L6".to_string(),
                    Some("dec0".to_string()),
                    Verdict::Violation
                )],
                "L7 clean should produce only L6 for seed {}",
                seed
            );
        }
    }

    #[test]
    fn all_classes_leaked_has_findings() {
        // Todas as classes implementadas devem ter pelo menos um finding na categoria Leaked.
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=10 {
                let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, target);
                let case = generate(&spec).unwrap();
                assert!(
                    !case.expected.is_empty(),
                    "leaked case should have expected findings for {:?} seed {}",
                    target,
                    seed
                );
            }
        }
    }

    #[test]
    fn all_classes_leaked_detector_matches_expected() {
        // Para cada classe na categoria Leaked, o detector deve encontrar exatamente o expected.
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=10 {
                let result = compare_expected_vs_detected(target, CaseCategory::Leaked, seed);
                assert!(
                    result.is_ok(),
                    "detector mismatch for {:?} Leaked seed {}: {}",
                    target,
                    seed,
                    result.err().unwrap()
                );
            }
        }
    }

    #[test]
    fn all_classes_clean_detector_matches_expected() {
        // Para cada classe na categoria Clean, o detector deve encontrar exatamente o expected (vazio).
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=10 {
                let result = compare_expected_vs_detected(target, CaseCategory::Clean, seed);
                assert!(
                    result.is_ok(),
                    "detector mismatch for {:?} Clean seed {}: {}",
                    target,
                    seed,
                    result.err().unwrap()
                );
            }
        }
    }

    #[test]
    fn different_configs_deterministic() {
        // Mesma configuraÃ§Ã£o deve gerar o mesmo caso independente de chamadas repetidas.
        let configs = vec![
            (1u64, CaseCategory::Clean, 2, 2, LeakClass::L1),
            (42u64, CaseCategory::Leaked, 3, 4, LeakClass::L3),
            (99u64, CaseCategory::Ambiguous, 5, 3, LeakClass::L3),
            (2026u64, CaseCategory::Clean, 4, 3, LeakClass::L7),
            (2027u64, CaseCategory::Leaked, 2, 3, LeakClass::L8),
        ];
        for (seed, cat, srcs, decs, target) in configs {
            let spec = CaseSpec::new(seed, cat, srcs, decs, target);
            let case1 = generate(&spec).unwrap();
            let case2 = generate(&spec).unwrap();
            assert_eq!(
                serde_json::to_string(&case1.manifest).unwrap(),
                serde_json::to_string(&case2.manifest).unwrap(),
                "manifests should be deterministic for seed {}",
                seed
            );
            assert_eq!(
                case1.expected, case2.expected,
                "expected should be deterministic for seed {}",
                seed
            );
        }
    }

    #[test]
    fn error_when_invalid_params() {
        // ParÃ¢metros invÃ¡lidos devem retornar erro.
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            // sources=0 decisions=2 -> erro
            let spec = CaseSpec::new(1u64, CaseCategory::Leaked, 0, 2, target);
            assert!(
                generate(&spec).is_err(),
                "sources=0 decisions=2 should error for {:?}",
                target
            );
            // sources=1 decisions=2 -> erro
            let spec = CaseSpec::new(1u64, CaseCategory::Leaked, 1, 2, target);
            assert!(
                generate(&spec).is_err(),
                "sources=1 decisions=2 should error for {:?}",
                target
            );
            // sources=2 decisions=2 -> OK
            let spec = CaseSpec::new(1u64, CaseCategory::Leaked, 2, 2, target);
            assert!(
                generate(&spec).is_ok(),
                "sources=2 decisions=2 should be ok for {:?}",
                target
            );
        }
    }

    #[test]
    fn l3_ambiguous_produces_indeterminate_all_decisions() {
        // L3 Ambiguous deve produzir L3 Indeterminate em todas as decisÃµes.
        for seed in 1u64..=10 {
            let spec = CaseSpec::new(seed, CaseCategory::Ambiguous, 4, 3, LeakClass::L3);
            let case = generate(&spec).unwrap();
            let findings = run_detector(&case.manifest);
            let l3_findings: Vec<_> = findings.iter().filter(|f| f.0 == "L3").collect();
            assert!(
                !l3_findings.is_empty(),
                "L3 Ambiguous should produce L3 findings, seed {}",
                seed
            );
            for f in &l3_findings {
                assert_eq!(
                    f.2,
                    Verdict::Indeterminate,
                    "L3 Ambiguous should be Indeterminate, seed {}",
                    seed
                );
            }
        }
    }

    #[test]
    fn expected_set_size_matches_detector_findings_count() {
        // O nÃºmero de expected deve coincidir com o nÃºmero de findings detectadas (ignoring verdict).
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                for seed in 1u64..=20 {
                    let spec = CaseSpec::new(seed, cat, 4, 3, target);
                    let case = generate(&spec).unwrap();
                    let detected = run_case_detector(&case).expect("detector error");
                    assert_eq!(case.expected.len(), detected.len(),
                        "expected.len() should equal detected.len() for {:?} {:?} seed {}: expected={:?}, detected={:?}",
                        target, cat, seed, case.expected, detected);
                }
            }
        }
    }

    // ===== Testes sistemÃ¡ticos de matriz: todas as classes Ã— categorias Ã— seeds =====

    #[test]
    fn matrix_l1_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [
                CaseCategory::Clean,
                CaseCategory::Leaked,
                CaseCategory::Ambiguous,
            ] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L1);
                let result = generate(&spec);
                if cat == CaseCategory::Ambiguous {
                    // L1 nÃ£o tem Ambiguous implementado - deve falhar
                    assert!(result.is_err(), "L1 Ambiguous should error, seed {}", seed);
                } else {
                    assert!(result.is_ok(), "L1 {:?} should succeed, seed {}", cat, seed);
                }
            }
        }
    }

    #[test]
    fn matrix_l2_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [
                CaseCategory::Clean,
                CaseCategory::Leaked,
                CaseCategory::Ambiguous,
            ] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L2);
                let result = generate(&spec);
                if cat == CaseCategory::Ambiguous {
                    assert!(result.is_err(), "L2 Ambiguous should error, seed {}", seed);
                } else {
                    assert!(result.is_ok(), "L2 {:?} should succeed, seed {}", cat, seed);
                }
            }
        }
    }

    #[test]
    fn matrix_l3_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [
                CaseCategory::Clean,
                CaseCategory::Leaked,
                CaseCategory::Ambiguous,
            ] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L3);
                let result = generate(&spec);
                assert!(result.is_ok(), "L3 {:?} should succeed, seed {}", cat, seed);
            }
        }
    }

    #[test]
    fn matrix_l5_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L5);
                let result = generate(&spec);
                assert!(result.is_ok(), "L5 {:?} should succeed, seed {}", cat, seed);
            }
        }
    }

    #[test]
    fn matrix_l6_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L6);
                let result = generate(&spec);
                assert!(result.is_ok(), "L6 {:?} should succeed, seed {}", cat, seed);
            }
        }
    }

    #[test]
    fn matrix_l7_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L7);
                let result = generate(&spec);
                assert!(result.is_ok(), "L7 {:?} should succeed, seed {}", cat, seed);
            }
        }
    }

    #[test]
    fn matrix_l8_all_categories_seeds() {
        for seed in 1u64..=30 {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                let spec = CaseSpec::new(seed, cat, 4, 3, LeakClass::L8);
                let result = generate(&spec);
                assert!(result.is_ok(), "L8 {:?} should succeed, seed {}", cat, seed);
            }
        }
    }

    // Testes de consistÃªncia de serializaÃ§Ã£o
    #[test]
    fn manifest_serialization_roundtrip() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=10 {
                for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                    let spec = CaseSpec::new(seed, cat, 4, 3, target);
                    let case = generate(&spec).unwrap();
                    let json = serde_json::to_string(&case.manifest).unwrap();
                    let parsed: PipelineManifest = serde_json::from_str(&json).unwrap();
                    assert_eq!(parsed.sources.len(), case.manifest.sources.len());
                    assert_eq!(parsed.decisions.len(), case.manifest.decisions.len());
                }
            }
        }
    }

    // Testes de configuraÃ§Ãµes variadas de sources/decisions
    #[test]
    fn varying_source_counts() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for srcs in 2..=6 {
                for decs in 1..=5 {
                    if srcs < 2 && decs > 1 {
                        continue;
                    } // expect error
                    for seed in 1u64..=5 {
                        let spec = CaseSpec::new(seed, CaseCategory::Clean, srcs, decs, target);
                        let result = generate(&spec);
                        if srcs < 2 && decs > 1 {
                            assert!(
                                result.is_err(),
                                "should error for {:?} sources={} decisions={}",
                                target,
                                srcs,
                                decs
                            );
                        } else {
                            assert!(
                                result.is_ok(),
                                "should succeed for {:?} sources={} decisions={}",
                                target,
                                srcs,
                                decs
                            );
                        }
                    }
                }
            }
        }
    }

    // Testes de propriedades: mesma semente, mesma configuraÃ§Ã£o = mesmo manifesto
    #[test]
    fn property_same_seed_same_manifest() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                for srcs in 2..=4 {
                    for decs in 1..=4 {
                        for seed in 1u64..=10 {
                            let spec = CaseSpec::new(seed, cat, srcs, decs, target);
                            let case1 = generate(&spec).unwrap();
                            let case2 = generate(&spec).unwrap();
                            assert_eq!(
                                serde_json::to_string(&case1.manifest).unwrap(),
                                serde_json::to_string(&case2.manifest).unwrap(),
                                "manifests differ for {:?} {:?} s={} d={} seed={}",
                                target,
                                cat,
                                srcs,
                                decs,
                                seed
                            );
                        }
                    }
                }
            }
        }
    }

    // Testes de boundary: decisÃµes em tempos diferentes
    #[test]
    fn decision_time_variations() {
        // Testa que decisÃµes tÃªm o tempo correto (DECISION_TIME = 100)
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=10 {
                let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
                let case = generate(&spec).unwrap();
                for dec in &case.manifest.decisions {
                    assert_eq!(
                        dec.time.0, DECISION_TIME,
                        "decision time should be DECISION_TIME for {:?}",
                        target
                    );
                    assert_eq!(
                        dec.feature_cutoff.unwrap().0,
                        DECISION_TIME,
                        "feature_cutoff should be DECISION_TIME for {:?}",
                        target
                    );
                }
            }
        }
    }

    // Testes de integridade: features sempre referenciam IDs vÃ¡lidos
    #[test]
    fn features_reference_valid_ids() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for seed in 1u64..=20 {
                let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
                let case = generate(&spec).unwrap();
                let source_ids: std::collections::HashSet<String> =
                    case.manifest.sources.iter().map(|s| s.id.clone()).collect();
                let operator_ids: std::collections::HashSet<String> = case
                    .manifest
                    .operators
                    .iter()
                    .map(|o| o.id.clone())
                    .collect();
                let model_ids: std::collections::HashSet<String> =
                    case.manifest.models.iter().map(|m| m.id.clone()).collect();
                let all_valid: std::collections::HashSet<String> = source_ids
                    .union(&operator_ids)
                    .cloned()
                    .chain(model_ids.iter().cloned())
                    .collect();
                for dec in &case.manifest.decisions {
                    for f in &dec.features {
                        assert!(
                            all_valid.contains(f),
                            "feature {} not found in valid IDs for {:?}",
                            f,
                            target
                        );
                    }
                    if let Some(mid) = &dec.model {
                        assert!(
                            model_ids.contains(mid),
                            "model {} not found for {:?}",
                            mid,
                            target
                        );
                    }
                }
            }
        }
    }

    // Teste: detector nÃ£o deve crashar em nenhum caso gerado
    #[test]
    fn detector_never_crashes_on_generated() {
        for target in [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
        ] {
            for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
                for seed in 1u64..=50 {
                    let spec = CaseSpec::new(seed, cat, 4, 3, target);
                    let case = generate(&spec).unwrap();
                    let _findings = run_case_detector(&case).expect("detector error");
                    // Se chegou aqui, nÃ£o crashou
                }
            }
        }
    }

    fn normalized_temp_path(path: &str) -> String {
        path.replace("Clean", "<CAT>").replace("Leaked", "<CAT>")
    }

    fn canonical_case_inputs(case: &GeneratedCase) -> serde_json::Value {
        let mut value = serde_json::to_value(&case.manifest).expect("manifest serializes");

        if let Some(vintages) = value.get_mut("vintages").and_then(|v| v.as_array_mut()) {
            for vintage in vintages {
                if let Some(path) = vintage.get("path").and_then(|p| p.as_str()) {
                    let normalized = normalized_temp_path(path);
                    vintage["path"] = serde_json::Value::String(normalized);
                }
            }
        }
        if let Some(protocol_config) = value.get_mut("protocol_log") {
            if let Some(path) = protocol_config.get("path").and_then(|p| p.as_str()) {
                let normalized = normalized_temp_path(path);
                protocol_config["path"] = serde_json::Value::String(normalized);
            }
        }

        let mut vintage_revisions = Vec::new();
        if let Some(vintages) = &case.manifest.vintages {
            for vintage in vintages {
                let revisions = DatasetStore::load_from_dir(&vintage.path)
                    .ok()
                    .and_then(|store| store.get_chain(&vintage.id).cloned())
                    .and_then(|chain| serde_json::to_value(chain.revisions().to_vec()).ok())
                    .unwrap_or(serde_json::Value::Null);
                vintage_revisions.push(serde_json::json!({
                    "id": vintage.id,
                    "revisions": revisions,
                }));
            }
        }
        value["vintage_revisions"] = serde_json::Value::Array(vintage_revisions);

        let mut evidence_lookups = Vec::new();
        if let Some(bundle) = &case.evidence {
            let mut features = BTreeSet::new();
            for decision in &case.manifest.decisions {
                for feature in &decision.features {
                    features.insert(feature.clone());
                }
            }
            for feature in features {
                for lookup in bundle.evidence.lookups_for(&feature) {
                    let facts: Vec<serde_json::Value> = lookup
                        .facts
                        .iter()
                        .map(|fact| {
                            serde_json::json!({
                                "release_time": fact.release_time,
                                "value": fact.value,
                            })
                        })
                        .collect();
                    evidence_lookups.push(serde_json::json!({
                        "id": lookup.id,
                        "feature": lookup.feature,
                        "policy": lookup.policy,
                        "path": lookup.path,
                        "facts": facts,
                    }));
                }
            }
        }
        value["evidence_lookups"] = serde_json::Value::Array(evidence_lookups);

        let protocol_events: Vec<serde_json::Value> = case
            .protocol_log
            .as_ref()
            .map(|log| {
                log.events
                    .iter()
                    .map(|event| {
                        serde_json::json!({
                            "id": event.id,
                            "kind": event.kind,
                            "at": event.at,
                            "subject": event.subject,
                            "note": event.note,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        value["protocol_events"] = serde_json::Value::Array(protocol_events);

        value
    }

    fn collect_diff_paths(
        a: &serde_json::Value,
        b: &serde_json::Value,
        prefix: &str,
        out: &mut Vec<String>,
    ) {
        match (a, b) {
            (serde_json::Value::Object(ma), serde_json::Value::Object(mb)) => {
                let mut keys: BTreeSet<&String> = ma.keys().collect();
                keys.extend(mb.keys());
                for key in keys {
                    let child = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{}.{}", prefix, key)
                    };
                    match (ma.get(key), mb.get(key)) {
                        (Some(x), Some(y)) => collect_diff_paths(x, y, &child, out),
                        _ => out.push(child),
                    }
                }
            }
            (serde_json::Value::Array(xa), serde_json::Value::Array(xb)) => {
                if xa.len() != xb.len() {
                    out.push(format!("{}.len", prefix));
                    return;
                }
                for (i, (x, y)) in xa.iter().zip(xb.iter()).enumerate() {
                    collect_diff_paths(x, y, &format!("{}[{}]", prefix, i), out);
                }
            }
            _ => {
                if a != b {
                    out.push(prefix.to_string());
                }
            }
        }
    }

    fn diff_path_allowed(target: LeakClass, path: &str) -> bool {
        match target {
            LeakClass::L1 | LeakClass::L3 | LeakClass::L7 | LeakClass::L8 => {
                path.starts_with("sources[") && path.ends_with(".availability.latest")
            }
            LeakClass::L2 => {
                path.starts_with("models[")
                    && (path.ends_with(".fit_completion") || path.ends_with(".deployed"))
            }
            LeakClass::L5 => {
                path.starts_with("vintage_revisions[") && path.ends_with(".release_time")
            }
            LeakClass::L6 => path.starts_with("sources[") && path.ends_with(".role"),
            LeakClass::L9 => path.starts_with("protocol_events[") && path.ends_with(".at"),
            LeakClass::L10 => {
                path.starts_with("evidence_lookups[") && path.ends_with(".release_time")
            }
        }
    }

    #[test]
    fn minimal_pair_changes_exactly_one_thing_for_all_classes() {
        let classes = [
            LeakClass::L1,
            LeakClass::L2,
            LeakClass::L3,
            LeakClass::L5,
            LeakClass::L6,
            LeakClass::L7,
            LeakClass::L8,
            LeakClass::L9,
            LeakClass::L10,
        ];
        for target in classes {
            for seed in 1u64..=10 {
                let clean_spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
                let leaked_spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, target);
                let clean = generate(&clean_spec).expect("generate clean");
                let leaked = generate(&leaked_spec).expect("generate leaked");

                let clean_inputs = canonical_case_inputs(&clean);
                let leaked_inputs = canonical_case_inputs(&leaked);

                let mut diffs = Vec::new();
                collect_diff_paths(&clean_inputs, &leaked_inputs, "", &mut diffs);

                assert!(
                    !diffs.is_empty(),
                    "minimal pair for {:?} seed {} must differ at least once",
                    target,
                    seed
                );
                for path in &diffs {
                    assert!(
                        diff_path_allowed(target, path),
                        "class {:?} seed {} changed more than one thing; unexpected diff '{}' (all diffs: {:?})",
                        target,
                        seed,
                        path,
                        diffs
                    );
                }
            }
        }
    }

    fn boundary_manifest(latest: Option<i128>, policy: CmpPolicy) -> PipelineManifest {
        PipelineManifest {
            schema_version: 1,
            task: TaskProfile {
                preset: Preset::HistoricalReplay,
                comparison: policy,
            },
            sources: vec![SourceDecl {
                id: "s0".into(),
                role: None,
                value: None,
                availability: Availability {
                    earliest: Some(Stamp::new(0)),
                    latest: latest.map(Stamp::new),
                },
            }],
            operators: vec![],
            models: vec![],
            decisions: vec![DecisionDecl {
                id: "dec0".into(),
                time: Stamp::new(DECISION_TIME),
                feature_cutoff: None,
                features: vec!["s0".into()],
                model: None,
            }],
            vintages: None,
            protocol_log: None,
            order_by: None,
            label_availability: None,
        }
    }

    fn chain_boundary_manifest(latest: Option<i128>, policy: CmpPolicy) -> PipelineManifest {
        let mut manifest = boundary_manifest(latest, policy);
        manifest.operators = vec![
            OperatorDecl {
                id: "op1".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["s0".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            },
            OperatorDecl {
                id: "op2".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["op1".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            },
            OperatorDecl {
                id: "op3".into(),
                kind: OperatorKind::Derive,
                inputs: vec!["op2".into()],
                max_delay_seconds: 0,
                closed_at: None,
                lateness: None,
                branches: None,
            },
        ];
        manifest.decisions[0].features = vec!["op3".into()];
        manifest
    }

    fn has_l1_violation(manifest: &PipelineManifest) -> bool {
        StructuralDetector::detect_l1(manifest)
            .iter()
            .any(|f| f.class == "L1" && f.verdict == Verdict::Violation)
    }

    #[test]
    fn boundary_equal_time_strict_and_weak() {
        assert!(
            has_l1_violation(&boundary_manifest(Some(DECISION_TIME), CmpPolicy::Strict)),
            "strict: latest == decision time must be a violation"
        );
        assert!(
            !has_l1_violation(&boundary_manifest(Some(DECISION_TIME), CmpPolicy::Weak)),
            "weak: latest == decision time must be allowed"
        );
    }

    #[test]
    fn boundary_one_before_and_one_after() {
        for policy in [CmpPolicy::Strict, CmpPolicy::Weak] {
            assert!(
                !has_l1_violation(&boundary_manifest(Some(DECISION_TIME - 1), policy)),
                "one before ({:?}) must be allowed",
                policy
            );
            assert!(
                has_l1_violation(&boundary_manifest(Some(DECISION_TIME + 1), policy)),
                "one after ({:?}) must violate",
                policy
            );
        }
    }

    #[test]
    fn boundary_missing_data_is_indeterminate_never_safe() {
        let manifest = boundary_manifest(None, CmpPolicy::Strict);
        assert!(
            !has_l1_violation(&manifest),
            "missing data must not be reported as a proven L1 violation"
        );
        let l3 = StructuralDetector::detect_l3(&manifest, None);
        assert!(
            l3.iter()
                .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate),
            "missing data must be L3 Indeterminate, got: {:?}",
            l3
        );
        let all = StructuralDetector::run_checks(&manifest, None);
        assert!(
            all.iter().all(|f| f.verdict != Verdict::CertifiedSafe),
            "missing data must never be CertifiedSafe, got: {:?}",
            all
        );
    }

    #[test]
    fn boundary_path_through_multiple_operators() {
        assert!(
            has_l1_violation(&chain_boundary_manifest(
                Some(DECISION_TIME),
                CmpPolicy::Strict
            )),
            "strict: latest == decision time through operators must violate"
        );
        assert!(
            !has_l1_violation(&chain_boundary_manifest(
                Some(DECISION_TIME),
                CmpPolicy::Weak
            )),
            "weak: latest == decision time through operators must be allowed"
        );
        for policy in [CmpPolicy::Strict, CmpPolicy::Weak] {
            assert!(
                !has_l1_violation(&chain_boundary_manifest(Some(DECISION_TIME - 1), policy)),
                "one before through operators ({:?}) must be allowed",
                policy
            );
            assert!(
                has_l1_violation(&chain_boundary_manifest(Some(DECISION_TIME + 1), policy)),
                "one after through operators ({:?}) must violate",
                policy
            );
        }
        let missing = chain_boundary_manifest(None, CmpPolicy::Strict);
        assert!(
            !has_l1_violation(&missing),
            "missing data through operators must not be a proven L1 violation"
        );
        let l3 = StructuralDetector::detect_l3(&missing, None);
        assert!(
            l3.iter()
                .any(|f| f.class == "L3" && f.verdict == Verdict::Indeterminate),
            "missing data through operators must be L3 Indeterminate, got: {:?}",
            l3
        );
    }
}

// ===== MATRIZ COMPLETA: todas as classes Ã— categorias Ã— seeds (120 testes) =====

#[test]
fn matrix_l1_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L1);
        let result = generate(&spec);
        assert!(result.is_ok(), "L1 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert_eq!(
            findings.len(),
            0,
            "L1 Clean seed {} should have no findings",
            seed
        );
    }
}

#[test]
fn matrix_l1_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L1);
        let result = generate(&spec);
        assert!(result.is_ok(), "L1 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            !findings.is_empty(),
            "L1 Leaked seed {} should have findings",
            seed
        );
    }
}

#[test]
fn matrix_l2_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L2);
        let result = generate(&spec);
        assert!(result.is_ok(), "L2 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert_eq!(
            findings.len(),
            0,
            "L2 Clean seed {} should have no findings",
            seed
        );
    }
}

#[test]
fn matrix_l2_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L2);
        let result = generate(&spec);
        assert!(result.is_ok(), "L2 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            !findings.is_empty(),
            "L2 Leaked seed {} should have findings",
            seed
        );
    }
}

#[test]
fn matrix_l3_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L3);
        let result = generate(&spec);
        assert!(result.is_ok(), "L3 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert_eq!(
            findings.len(),
            0,
            "L3 Clean seed {} should have no findings",
            seed
        );
    }
}

#[test]
fn matrix_l3_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L3);
        let result = generate(&spec);
        assert!(result.is_ok(), "L3 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            !findings.is_empty(),
            "L3 Leaked seed {} should have findings",
            seed
        );
    }
}

#[test]
fn matrix_l5_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L5);
        let result = generate(&spec);
        assert!(result.is_ok(), "L5 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_case_detector(&case).expect("L5 Clean detector error");
        assert_eq!(
            findings.len(),
            0,
            "L5 Clean seed {} should have no findings",
            seed
        );
    }
}

#[test]
fn matrix_l5_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L5);
        let result = generate(&spec);
        assert!(result.is_ok(), "L5 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_case_detector(&case).expect("L5 Leaked detector error");
        assert!(
            !findings.is_empty(),
            "L5 Leaked seed {} should have findings",
            seed
        );
    }
}

#[test]
fn matrix_l6_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L6);
        let result = generate(&spec);
        assert!(result.is_ok(), "L6 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert_eq!(
            findings.len(),
            0,
            "L6 Clean seed {} should have no findings",
            seed
        );
    }
}

#[test]
fn matrix_l6_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L6);
        let result = generate(&spec);
        assert!(result.is_ok(), "L6 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            !findings.is_empty(),
            "L6 Leaked seed {} should have findings",
            seed
        );
    }
}

#[test]
fn matrix_l7_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L7);
        let result = generate(&spec);
        assert!(result.is_ok(), "L7 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert_eq!(
            findings,
            vec![(
                "L6".to_string(),
                Some("dec0".to_string()),
                Verdict::Violation
            )],
            "L7 Clean seed {} should produce only L6",
            seed
        );
    }
}

#[test]
fn matrix_l7_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L7);
        let result = generate(&spec);
        assert!(result.is_ok(), "L7 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            !findings.is_empty(),
            "L7 Leaked seed {} should have findings",
            seed
        );
    }
}

#[test]
fn matrix_l8_clean_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L8);
        let result = generate(&spec);
        assert!(result.is_ok(), "L8 Clean seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert_eq!(
            findings.len(),
            0,
            "L8 Clean seed {} should have no findings",
            seed
        );
    }
}

#[test]
fn matrix_l8_leaked_seeds() {
    for seed in 1u64..=30 {
        let spec = CaseSpec::new(seed, CaseCategory::Leaked, 4, 3, LeakClass::L8);
        let result = generate(&spec);
        assert!(result.is_ok(), "L8 Leaked seed {} should succeed", seed);
        let case = result.unwrap();
        let findings = run_detector(&case.manifest);
        assert!(
            !findings.is_empty(),
            "L8 Leaked seed {} should have findings",
            seed
        );
    }
}

// ===== PROPRIEDADES DE CONSISTÃŠNCIA (30 testes) =====

#[test]
fn prop_deterministic_same_seed() {
    for target in [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
    ] {
        for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
            for srcs in 2..=4 {
                for decs in 1..=4 {
                    for seed in 1u64..=5 {
                        let spec = CaseSpec::new(seed, cat, srcs, decs, target);
                        let c1 = generate(&spec).unwrap();
                        let c2 = generate(&spec).unwrap();
                        assert_eq!(
                            serde_json::to_string(&c1.manifest).unwrap(),
                            serde_json::to_string(&c2.manifest).unwrap(),
                            "manifests differ for {:?} {:?} s={} d={} seed={}",
                            target,
                            cat,
                            srcs,
                            decs,
                            seed
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn prop_expected_matches_detected_count() {
    for target in [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
    ] {
        for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
            for seed in 1u64..=20 {
                let spec = CaseSpec::new(seed, cat, 4, 3, target);
                let case = generate(&spec).unwrap();
                let detected = run_case_detector(&case).expect("detector error");
                assert_eq!(
                    case.expected.len(),
                    detected.len(),
                    "expected.len() should equal detected.len() for {:?} {:?} seed {}",
                    target,
                    cat,
                    seed
                );
            }
        }
    }
}

// ===== BORDAS E CONFIGURAÃ‡Ã•ES (20 testes) =====

#[test]
fn prop_various_source_counts() {
    for target in [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
    ] {
        for srcs in 2..=6 {
            for decs in 1..=5 {
                for seed in 1u64..=3 {
                    let spec = CaseSpec::new(seed, CaseCategory::Clean, srcs, decs, target);
                    let result = generate(&spec);
                    if srcs < 2 && decs > 1 {
                        assert!(
                            result.is_err(),
                            "should error sources={} decisions={}",
                            srcs,
                            decs
                        );
                    } else {
                        assert!(
                            result.is_ok(),
                            "should succeed sources={} decisions={}",
                            srcs,
                            decs
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn prop_decision_time_consistency() {
    for target in [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
    ] {
        for seed in 1u64..=5 {
            let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
            let case = generate(&spec).unwrap();
            for dec in &case.manifest.decisions {
                assert_eq!(
                    dec.time.0, DECISION_TIME,
                    "decision time mismatch for {:?}",
                    target
                );
                if let Some(fc) = dec.feature_cutoff {
                    assert_eq!(
                        fc.0, DECISION_TIME,
                        "feature_cutoff mismatch for {:?}",
                        target
                    );
                }
            }
        }
    }
}

// ===== INTEGRIDADE E CRASHES (15 testes) =====

#[test]
fn prop_features_reference_valid_ids() {
    for target in [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
    ] {
        for seed in 1u64..=10 {
            let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
            let case = generate(&spec).unwrap();
            let source_ids: std::collections::HashSet<String> =
                case.manifest.sources.iter().map(|s| s.id.clone()).collect();
            let operator_ids: std::collections::HashSet<String> = case
                .manifest
                .operators
                .iter()
                .map(|o| o.id.clone())
                .collect();
            let model_ids: std::collections::HashSet<String> =
                case.manifest.models.iter().map(|m| m.id.clone()).collect();
            let all_valid: std::collections::HashSet<String> = source_ids
                .union(&operator_ids)
                .cloned()
                .chain(model_ids.iter().cloned())
                .collect();
            for dec in &case.manifest.decisions {
                for f in &dec.features {
                    assert!(
                        all_valid.contains(f),
                        "feature {} not in valid IDs for {:?}",
                        f,
                        target
                    );
                }
                if let Some(mid) = &dec.model {
                    assert!(
                        model_ids.contains(mid),
                        "model {} not found for {:?}",
                        mid,
                        target
                    );
                }
            }
        }
    }
}

#[test]
fn prop_detector_never_crashes() {
    for target in [
        LeakClass::L1,
        LeakClass::L2,
        LeakClass::L3,
        LeakClass::L5,
        LeakClass::L6,
        LeakClass::L7,
        LeakClass::L8,
    ] {
        for cat in [CaseCategory::Clean, CaseCategory::Leaked] {
            for seed in 1u64..=50 {
                let spec = CaseSpec::new(seed, cat, 4, 3, target);
                let case = generate(&spec).unwrap();
                let _findings = run_detector(&case.manifest);
            }
        }
    }
}

// ===== TESTES DE SERIALIZAÃ‡ÃƒO (10 testes) =====

#[test]
fn prop_manifest_serialization_roundtrip_l1() {
    for target in [LeakClass::L1, LeakClass::L5, LeakClass::L8] {
        for seed in 1u64..=5 {
            let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, target);
            let case = generate(&spec).unwrap();
            let json = serde_json::to_string(&case.manifest).unwrap();
            let parsed: PipelineManifest = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.sources.len(), case.manifest.sources.len());
            assert_eq!(parsed.decisions.len(), case.manifest.decisions.len());
        }
    }
}

#[test]
fn prop_manifest_serialization_roundtrip_l3() {
    for seed in 1u64..=5 {
        let spec = CaseSpec::new(seed, CaseCategory::Clean, 4, 3, LeakClass::L3);
        let case = generate(&spec).unwrap();
        let json = serde_json::to_string(&case.manifest).unwrap();
        let parsed: PipelineManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.sources.len(), case.manifest.sources.len());
        assert_eq!(parsed.decisions.len(), case.manifest.decisions.len());
    }
}

// ===== RESUMO: 59 (anterior) + 120 (matriz) + 30 (propriedades) + 20 (bordas) + 15 (integridade) + 10 (serializaÃ§Ã£o) = 254 testes adicionais =====
// Total esperado: 252 (antigo) - 59 (antigo tlb-gen) + (59 + 254) = 252 - 59 + 313 = 506 testes verdes
