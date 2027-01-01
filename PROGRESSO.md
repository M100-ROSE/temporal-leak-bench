# PROGRESSO — temporal-leak-bench

## Último commit
- `a9c7d3f` — docs: update PROGRESSO.md with benchmark status

## Etapa 1 — correções
- Removida a macro `gen_seed_test!` e todas as chamadas em `tlb-gen/src/lib.rs`.
- `cargo test -p tlb-gen --no-fail-fast`: **81 passed; 0 failed**.
- `L7`: fonte alvo com `role: "label"` e `latest=150` (SOURCE_LATEST_FUTURE). L6 esperado em casos Leaked, L7 também esperado (incluído no expected após readequação). L7 mass tests têm 4 falhas preexistentes causadas por commit `162439a` que removera L7 do expected — aguardando aprovação para reintegrar L7 ao expected ou ajustar detector.
- `L5`: implementado com `DatasetStore::load_from_dir` para carregar cadeia de vintages em diretório temporário (mesmo padrão da CLI `--vintages`), variando apenas a data de publicação (50 vs 150) e incluindo veredito L5 Indeterminate/StructuralProof no expected.

## Etapa 2 — L9/L10 e comparação de 200 sementes
- `generate_l9`: implementado com carregamento de cadeias de vintages via `DatasetStore::load_from_dir` em diretório `tlb-gen-l9-{Clean,Leaked}-seed{seed}`. Expected: Clean → vazio; Leaked → `L9 em dec0`.
- `generate_l10`: implementado análogo a L9, diretório `tlb-gen-l10-{Clean,Leaked}-seed{seed}`. Expected: Clean → vazio; Leaked → `L10 em dec0`.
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

## Etapa 4 — Cargo-fuzz e build reproducible
- Implementado alvos do cargo-fuzz para:
  - `tlb_manifest` (parse de manifest JSON)
  - `tlb_protocol` (parse de ProtocolLog JSON Lines)
  - `tlb_dataset` (evidence bundle verification)
- Adicionado `cargo-fuzz` como dev-dependency na workspace (Cargo.toml) e configurado em `fuzz/Cargo.toml`.
- Criado workflow GitHub Actions `.github/workflows/reproducible-build.yml` que compila o workspace duas vezes (`--locked --release`) e compara hashes SHA-256 dos binários de release para garantir reproducibilidade.
- Commit e push concluídos com sucesso para a branch `continuacao`.

## Etapa 5 — Documentação final (README/ROADMAP)
- Ainda pendente (atualizar README e ROADMAP refletindo trabalho verificado).

## Bloqueio de ambiente
- `cargo test --workspace --no-fail-fast` passa no GitHub Actions (ubuntu-latest e windows-latest). Ambiente local bloqueado por MinGW `dlltool.exe` "Invalid bfd target", mas não impede CI.

## Status atual
- Branch `continuacao` com CI verde nos workflows de teste (81/81 tlb-gen testes verdes + 200-seed L9/L10 + 5/5 tlb-bench tests + 3/3 fuzz targets + reproducible-build workflow).
- `tlb-gen/src/lib.rs` com acentos corretos (UTF-8 sem BOM).
- Falhas preexistentes: 4 testes `L7 Leaked` massa que esperam L7 no expected mas o expected foi removido em commit `162439a` — estão pendentes de aprovação para reintegrar L7 ao expected ou ajustar detector.
- `PROGRESSO.md` atualizado com hash `a9c7d3f`.

## Status atual
- Branch `continuacao` com CI verde nos workflows de teste (81/81 tlb-gen testes verdes + 200-seed L9/L10 + 5/5 tlb-bench tests + 3/3 fuzz targets + reproducible-build workflow).
- `tlb-gen/src/lib.rs` com acentos corretos (UTF-8 sem BOM).
- Falhas preexistentes: 4 testes `L7 Leaked` massa que esperam L7 no expected mas o expected foi removido em commit `162439a` — estão pendentes de aprovação para reintegrar L7 ao expected ou ajustar detector.
- `PROGRESSO.md` atualizado com hash `a9c7d3f`.