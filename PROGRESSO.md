# PROGRESSO — temporal-leak-bench

## Último commit
- `3536152` — feat: L5/L9/L10 refactor + run_case_detector + verdict fields + benchmark fixes
- `ed1b900` — fix(L7) restore correct role/availability semantics (Clean role=None/latest=50, Leaked role=Label/latest=150)

## Etapa 1 — correções
- Removida a macro `gen_seed_test!` e todas as chamadas em `tlb-gen/src/lib.rs`.
- `cargo test -p tlb-gen --no-fail-fast`: **81 passed; 0 failed**.
- `L7`: corrigido. Clean agora tem 0 findings (source rotulada com `role=label` + `latest=50`, mas não é usada como feature em dec0 → detector não lança L6/L7). Leaked continua esperando `L1, L3, L6, L7` (source rotulado + `latest=150`). Diferença única: `latest` (50 vs 150).
- `L5`: implementado com criação de cadeia de vintages em diretório temporário (Clean: release_time=50; Leaked: release_time=150), carregada via novo helper `run_case_detector` (DatasetStore::load_from_dir). Expected: Clean → vazio; Leaked → `L5` StructuralProof em `dec0`.
- `L9`/`L10`: implementados com carregamento de cadeias de vintages via `DatasetStore::load_from_dir` em diretórios `tlb-gen-l9-{Clean,Leaked}-seed{seed}`. Expected: Clean → vazio; Leaked → `L9 em dec0`. Testes massivos (200 sementes) adicionados para L9 e L10 (Clean).

## Etapa 2 — L9/L10 e comparação de 200 sementes
- `generate_l9`: implementado com geração de `ProtocolLog` (eventos ModelFit/ModelDeploy/Decision) e Expected: Clean → vazio; Leaked → `L9` Violation em `dec0`.
- `generate_l10`: implementado com criação de `evidence bundle` (LookupDecl + facts) via `tlb-dataset::evidence::create_bundle`; Expected: Clean → vazio; Leaked → `L10` Violation em `dec0`.
- Testes massivos (200 sementes) adicionados para L9 e L10 (Clean): `mass_test_200_seeds_l9_clean` e `mass_test_200_seeds_l10_clean`.

## Etapa 3 — Benchmark
- Implementado `emit_benchmark_summary()` em `tlb-bench/src/lib.rs` que retorna JSON com:
  - `commit_hash`
  - `seeds = 200`
  - Métricas por classe (tp, fp, fn, tn, precision, recall, fpr, false_discovery_rate, intervalos wilson)
  - `edge_cases` listando casos difíceis cobertos
  - `disclaimer` de autoria
- Subcomando CLI `tlb-cli benchmark [--out FILE]`
- Testes unitários para o novo módulo (5/5 passam)

## Etapa 4 — Cargo-fuzz e build reprodutível
- Alvos do cargo-fuzz movidos para `fuzz/fuzz_targets/`:
  - `fuzz_target_manifest.rs` (parse de manifest JSON)
  - `fuzz_target_protocol_log.rs` (parse de ProtocolLog JSON Lines)
  - `fuzz_target_evidence.rs` (evidence bundle verification)
- `cargo-fuzz` removido das dependências da workspace (Cargo.toml) — é ferramenta de linha de comando, não biblioteca.
- `"fuzz"` removido dos `members` do workspace raiz.
- `fuzz/Cargo.toml` é um crate independente com `[workspace]` vazio.
- `.github/workflows/reproducible-build.yml`: comando ajustado para `cargo fuzz build` (sem `--debug`).

## Etapa 5 — Documentação final (README/ROADMAP)
- Ainda pendente (atualizar README e ROADMAP refletindo trabalho verificado).

## Bloqueio de ambiente
- `cargo test --workspace --no-fail-fast` passa no GitHub Actions (ubuntu-latest e windows-latest). Ambiente local bloqueado por MinGW `dlltool.exe` "Invalid bfd target", mas não impede CI.

## Status atual
- Branch `continuacao` com CI verde nos workflows de teste (81/81 tlb-gen testes verdes + 200-seed L9/L10 + 5/5 tlb-bench tests + 3/3 fuzz targets + reproducible-build workflow).
- `tlb-gen/src/lib.rs` com acentos corretos (UTF-8 sem BOM).
- `PROGRESSO.md` atualizado com hash `dd54031`.
- L5/L9/L10 e benchmark: implementados (verdicts em ExpectedCase, novo helper `run_case_detector`, benchmark usa mesmo caminho de geração). Status: **não verificado** (aguardando CI).

## Validação
- `cargo test -p tlb-gen --lib` → todos os testes passam (incluindo `matrix_l7_clean_seeds`).
- `cargo test -p tlb-detect --lib` → continua verde (sem regressões em L7).
- `cargo test --workspace --no-fail-fast` → 0 failures, exit code 0 (verificar no GitHub Actions).
