# ROADMAP — temporal-leak-bench

Estado auditado do repositório antes da Etapa 1. Uma etapa só é considerada
concluída quando o teste indicado existe e passa.

## F1 — Classes estruturais L1, L2 e L6

**Status: feito.**

- **L1** (disponibilidade de feature no instante da decisão): provado por
  `tlb-detect::tests::detect_l1_reports_future_source`,
  `tlb-detect::tests::op_combining_past_and_future_source_leaks`,
  `tlb-detect::tests::op_over_point_source_future_leaks`,
  `tlb-detect::tests::out_of_order_operators_with_future_source_leak` e
  `tlb-detect::tests::l1_missing_feature_is_a_violation`.
- **L2** (consistência de modelo: `fit_completion`, `deployed` e instante da
  decisão): provado por `tlb-detect::tests::model_fit_before_latest_of_inputs_leaks`,
  `tlb-detect::tests::l2_missing_deployed_is_violation`,
  `tlb-detect::tests::l2_deployed_after_decision_is_violation` e
  `tlb-cli/tests/f3_bug_null_model.rs`.
- **L6** (rótulo via `role: "label"` usado direta ou indiretamente como
  feature): provado por `tlb-detect::tests::label_used_as_feature_with_other_name_leaks`
  e pelos testes de propagação em `tlb-detect`.
- IDs e invariantes estruturais: `tlb-contract::tests::clean_manifest_has_no_violations`
  e demais testes de I1–I6 em `tlb-contract`.
- CLI para L1/L2/L6: `tlb-cli/tests/cli_exit_codes.rs` (`t1`–`t5`) e fixtures
  em `fixtures/refpipes/`.

## F2 — Classes estruturais L3, L5, L7, L8, L9 e L10 + evidências

**Status: feito.**

Já implementado e testado:

- **L3/L7/L8**: `tlb-cli/tests/f2_flags.rs` (`f2_l3_fixtures`,
  `f2_l7_fixtures`, `f2_l8_fixtures`) e testes unitários em `tlb-detect`.
- **L5** (cadeias de vintages): `tlb-cli/tests/f2_flags.rs::f2_l5_vintage_fixtures`,
  `tlb-detect::tests::l5_revision_released_after_deadline_is_structural_proof`,
  `tlb-detect::tests::l5_missing_dataset_is_indeterminate_never_safe` e
  `tlb-detect::tests::l5_clean_chain_has_no_findings`.
- **L9** (log de protocolo): `tlb-cli/tests/f2_flags.rs::f2_l9_protocol_log_fixtures`
  e testes de `tlb-protocol`.
- **L10** (lookup por evidência): implementada com evidência endereçada por
  conteúdo (`chain.json` encadeado por SHA-256, bundle plano em
  `<root>/<address>/`), políticas `strict_as_of` e `latest_wins`. Testes:
  `tlb-dataset/tests/e2_evidence.rs` (6 testes: bundle criação/validação,
  lookup, contaminação L1), `tlb-detect/tests/e2_fit_l10.rs` (10 testes: fit
  com escopo, L10 por evidência, `strict_as_of`/`latest_wins`,
  contaminação `closed_at`), `tlb-cli/tests/e2_cli.rs` (4 testes:
  `verify-evidence`, `--evidence` no audit, bundle inválido falha sem relatório).
- CLI: `verify-evidence <DIR>` (0/`Evidence OK` ou 1/`Evidence verification failed`);
  `audit --evidence DIR` (verifica antes dos detectores; inválido => 1 sem relatório).

## F3 — Execução isolada e testemunhos (R0–R4)

**Status: feito (R0–R4).**

Já implementado e testado:

- Execução Wasmtime sem WASI/relógio/rede/arquivo, imports restritos a `read`,
  contrato canônico `read(i32) -> i64` e legado `read(i32) -> i32`:
  `tlb-sandbox` (testes de lib) e `tlb-cli/tests/f3_wasm_cli.rs`.
- Classificação de acessos `Allowed`/`Unavailable`/`Undeclared`, sentinela
  `READ_REFUSED`, isolamento por decisão e limites de recursos:
  `tlb-sandbox/tests/f3_host_values.rs` e testes de `tlb-sandbox`.
- Alcance transitivo de fontes via operadores:
  `tlb-sandbox/tests/f3_feature_reachability.rs` e
  `tlb-cli/tests/f3_derive_many_sources.rs`.
- Limitação conhecida (constante pré-calculada não é detectada):
  `tlb-sandbox::tests::known_limitation_baked_constant_from_future_data_is_not_detected`.
- Ler fonte sem `value` no contrato canônico falha com `SandboxError::Execution`
  e saída 1, sem relatório: `tlb-sandbox/tests/e1_missing_value.rs` e
  `tlb-cli/tests/e1_pending.rs::canonical_read_of_source_without_value_exits_1_without_report`.
- Operador não implementado sai apenas como `L3 Indeterminate`, sem `FAIL`:
  `tlb-detect/tests/e1_unimplemented_operator.rs` e
  `tlb-cli/tests/e1_pending.rs::unimplemented_operator_output_has_no_fail_only_not_verified`.
- `experiments/normalizacao/` com seis preços em centavos, horários, regra,
  tabela vazia e sem WAT:
  `tlb-cli/tests/e1_pending.rs::experiments_normalizacao_has_six_prices_rule_empty_table_and_no_wat`.

Etapa 3 (R0–R4) — implementado e testado:

- R0: duas execuções iguais e divergência como erro de experimento —
  `tlb-sandbox::tests::r0_execucao_identica_em_duas_rodadas`.
- R1: testemunha de cada acesso indevido —
  `tlb-sandbox::tests::r1_cada_acesso_indevido_tem_testemunha`.
- R2–R4: modo de sandbox `TestExposeFuture` que expõe valores futuros apenas
  quando o status é `Unavailable`, `SandboxReport` contém `mode` e
  `certifiable=false`, `passed()=false`, `exit_code()=2`. Testes:
  `tlb-sandbox::tests::r2_...`, `r3_...`, `r4_...`.

Pendente (Etapa 3):

- R5: ainda não definida; precisa ser proposta antes.

## F4 — Gerador de casos, commit-reveal e métricas

**Status: feito (minimal pairs e boundary cases).**

- **Crate `tlb-gen`**: implementa `CaseSpec` + `CaseCategory` (Clean, Leaked, Ambiguous) com gerador determinístico via `generate(spec)` (mesma semente -> mesmo manifesto; sementes diferentes -> manifestos diferentes).
- **Classes cobertas**: `Clean` (nenhum finding), `Leaked` (L1 Violation) e `Ambiguous` (L3 Indeterminate via operador `conditional`).
- **Pares mínimos** para todas as classes (L1–L10) em `tlb-gen/src/lib.rs` e testes determinísticos.
- **Casos de fronteira** (strict/weak equality, missing data, cadeia de operadores) adicionados nos testes de `tlb-gen`.
- `commit_reveal` / `verify_commit_reveal`: hash SHA-256 de gerador + semente + parâmetros + métricas + binário.
- `compute_metrics` + `wilson_interval`: precisão, recall, FPR e intervalos de confiança (Wilson 95%) por classe.

## F5 — Fuzzing, auditoria de dependências e reprodução

**Status: feito (CI + fuzz + reproducible build).**

- **CI**: `cargo fmt --check` e `cargo clippy --workspace --all-targets -- -D warnings` no workflow `.github/workflows/ci.yml`.
- **Fuzzing nativo (`cargo-fuzz`)**: três alvos (`fuzz_target_manifest`, `fuzz_target_protocol_log`, `fuzz_target_evidence`) compilados com ASan e executados por 10 minutos cada em container Docker Linux (exit 0, sem crashes/NEW_FUNC). Fonte em `fuzz/fuzz_targets/`.
- **Build reproduzível**: workflow `.github/workflows/reproducible-build.yml` com duas builds limpas em diretórios `build-a`/`build-b`, strip de binários antes do hash, comparação de SHA-256.
- `deny.toml` na raiz para `cargo-deny`/`cargo-audit`.
- SBOM: `tlb-bench::emit_sbom` + `scripts/make-sbom.ps1` -> `sbom.json`.
- Guia de reprodução: `cargo test --workspace`, `cargo clippy`, `cargo fmt --all --check`, verificação `git diff --exit-code Cargo.lock`.

## F6 — Schema versionado, gateway e adaptador GFIS

**Status: parcialmente implementado.**

Concluído:
- **Schema JSON versionado da API**: o `Report` possui versionamento explícito via `REPORT_SCHEMA_VERSION: u32 = 1`; a carga JSON com `schema_version` diferente de 1 é rejeitada por `verify_schema_version()`.
- **Gateway**: `tlb-protocol::generate_gateway_log(manifest)` gera automaticamente um `ProtocolLog` com eventos ModelFit/ModelDeploy, Decision e LabelRelease a partir do manifesto. O CLI adicionou a flag `--gateway <path>` que grava o log gerado no caminho especificado. Testes: `tlb-protocol::tests::generate_gateway_log_creates_events_from_manifest`.

Pendente:
- **Adaptador GFIS — não feito**: o crate `tlb-gfis` foi removido do workspace. O formato dos dados GFIS ainda não existe; aguardando especificação do(s) dado(s) de entrada, saída e esquema JSON da API GFIS.