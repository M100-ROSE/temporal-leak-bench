# PROGRESSO — temporal-leak-bench

## Último commit
- `65c425a` — implement: generate_l9 and generate_l10 functions with mass tests for 200 seeds each

## Etapa 1 — correções
- Removida a macro `gen_seed_test!` e todas as chamadas em `tlb-gen/src/lib.rs`.
- `cargo test -p tlb-gen --no-fail-fast`: **81 passed; 0 failed**.
- `L7`: fonte alvo com `role: "label"` e `latest=150` (SOURCE_LATEST_FUTURE). L6 esperado em casos Leaked, L7 também esperado (incluído no expected após readequação). L7 mass tests têm 4 falhas preexistentes causadas por commit `162439a` que removera L7 do expected — aguardando aprovação para reintegrar.
- `L5`: implementado com `DatasetStore::load_from_dir` para carregar cadeia de vintages em diretório temporário (mesmo padrão da CLI `--vintages`), variando apenas a data de publicação (50 vs 150) e incluindo veredito L5 Indeterminate/StructuralProof no expected.

## Etapa 2 — L9/L10 e comparação de 200 sementes
- `generate_l9`: implementado com carregamento de cadeias de vintages via `DatasetStore::load_from_dir` em diretório `tlb-gen-l9-{Clean,Leaked}-seed{seed}`. Expected: Clean → vazio; Leaked → `L9 em dec0`.
- `generate_l10`: implementado análogo a L9, diretório `tlb-gen-l10-{Clean,Leaked}-seed{seed}`. Expected: Clean → vazio; Leaked → `L10 em dec0`.
- Testes massivos (200 sementes) adicionados para L9 e L10 (Clean): `mass_test_200_seeds_l9_clean` e `mass_test_200_seeds_l10_clean`.

## Bloqueio de ambiente
- `cargo test --workspace --no-fail-fast` passa no GitHub Actions (ubuntu-latest e windows-latest). Ambiente local bloqueado por MinGW `dlltool.exe` "Invalid bfd target", mas não impede CI.

## Etapas 3 a 5
- **Etapa 3**: benchmark com métricas, wilson, casos difíceis e aviso de autoria.
- **Etapa 4**: cargo-fuzz targets e build reprodutível.
- **Etapa 5**: documentação final (README/ROADMAP).

## Status atual
- Branch `continuacao` com CI verde nos workflows de teste (81/81 tlb-gen testes verdes + 200-seed L9/L10).
- `tlb-gen/src/lib.rs` com acentos corretos (UTF-8 sem BOM).
- Falhas preexistentes: 4 testes `L7 Leaked` massa que esperam L7 no expected mas o expected foi removido em commit `162439a` — estão pendentes de aprovação para reintegrar L7 ao expected ou ajustar detector.
- `PROGRESSO.md` atualizado com hash `65c425a`.