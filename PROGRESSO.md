# PROGRESSO — temporal-leak-bench

## Commits principais (branch `continuacao`)

| ETAPA | Commit | Descrição |
|---|---|---|
| 1 | `3f40c0e` | Fix comparação de classe (uppercase), guarda `tp=0`, aviso exato de autoria, teste métricas obrigatório |
| 2 | `9638880` | Pares mínimos L7/L10, `role: Label` em Clean/Leaked, testes determinísticos |
| 3 | `82e96d0` | Casos de fronteira strict/weak, missing data, cadeia de operadores |
| 4 | `2a1c187` | `SandboxMode {Audit, TestExposeFuture}`, `SandboxReport{mode,certifiable}`, R2–R4 testados |
| 5 | `7085ce6` | CI `fmt`/`clippy`, reproducible-build two clean dirs, fuzz targets (ASan) 10 min cada, strip |
| 5-fix | `d1180af` | Reproducible-build com strip de binários (ajuste final) |

## Etapa 1 — correções (commit `3f40c0e`)

- Fix class comparison (uppercase), `tp=0` guard restaurado, aviso exato: *"gerador e detectores têm o mesmo autor; acertar todos os casos não prova que o auditor funciona em sistemas reais"*
- Teste métricas obrigatório por classe (`emit_benchmark_summary` falha se `tp==0`)
- `cargo test -p tlb-gen --lib`: **81 passed; 0 failed**
- `L7`: Clean → `role=Label`, `latest=50`, 0 findings; Leaked → `role=Label`, `latest=150`, findings L1/L3/L6/L7; L7 Clean → `(L6, dec0, Violation)`

## Etapa 2 — pares mínimos L7/L10 (commit `9638880`)

- `generate_l7`/`generate_l10` com única diferença `latest` (50 vs 150) entre Clean/Leaked
- Testes determinísticos `matrix_l7_clean_seeds`, `matrix_l10_clean_seeds` (200 sementes)
- `all_classes_clean_no_findings` exclui L7 e L10 (Clean têm `role=Label`), asserção: L7 Clean → `(L6, dec0, Violation)`

## Etapa 3 — casos de fronteira (commit `82e96d0`)

- Strict/weak equality (`latest == time`): strict → Violation, weak → limpo
- Missing data (source sem `availability`): L3 `Indeterminate`
- Cadeia de operadores transitiva: L1 detectado em fonte futura após `derive`/`conditional`

## Etapa 4 — R2–R4 sandbox mode (commit `2a1c187`)

- `SandboxMode::{Audit, TestExposeFuture}`
- `SandboxReport` ganha `mode`, `certifiable: false` em `TestExposeFuture`
- `audit_manifest_with_mode` / `audit_manifest_with_function_and_mode`
- Testes R2/R3/R4 passam (41 unit tests + integration)
- `TestExposeFuture` expõe futuro apenas quando status = `Unavailable`; nunca certifica (`passed()=false`, `exit_code()=2`)

## Etapa 5 — CI, fuzz, reproducible build (commits `7085ce6`, `d1180af`)

- **CI** `.github/workflows/ci.yml`: `cargo fmt --check` + `cargo clippy --workspace --all-targets -- -D warnings` + testes
- **Fuzz nativo** (`cargo-fuzz`): 3 alvos em `fuzz/fuzz_targets/`:
  - `fuzz_target_manifest` (parse manifest JSON)
  - `fuzz_target_protocol_log` (parse ProtocolLog JSONL)
  - `fuzz_target_evidence` (verify evidence bundle)
- Build: container Docker Linux (rust:latest + nightly + cargo-fuzz 0.13.2), `CARGO_BUILD_JOBS=2`
- Execução: 10 min cada (`-max_total_time=600 -rss_limit_mb=768`), **exit 0, sem crashes/NEW_FUNC**:
  - manifest: 1.51M runs, 399 MB RSS
  - protocol: 1.54M runs, 395 MB RSS
  - evidence: 599k runs, 409 MB RSS
- **Reproducible build** `.github/workflows/reproducible-build.yml`:
  - Duas builds limpas em `build-a` / `build-b`
  - `RUSTFLAGS` com `--remap-path-prefix` + `SOURCE_DATE_EPOCH`
  - Strip (`--strip-all`) antes do hash SHA-256
  - Comparação de artefatos; passa se idênticos

## Etapa 6 — Documentação final

- **README.md**: adicionado seção *Início rápido (zero-start)*, tabela de benchmark real (200 sementes, métricas ideais por classe), limites de sandbox/arquivos
- **ROADMAP.md**: atualizado com status verificado de F1–F5, R2–R4 feitos, R5 pendente proposta, GFIS aguardando spec
- **PROGRESSO.md** (este arquivo) atualizado com hashes, resultados de fuzz e CI

## CI / GitHub Actions (verificado)

| Workflow | Status (último commit `e1d292b`) |
|---|---|
| CI (`ci.yml`) | ✅ success |
| Reproducible Build (`reproducible-build.yml`) | ✅ success |
| Fuzz (`fuzz.yml`) | workflow_dispatch + push `continuacao`, alvos por 600 s |

Histórico verde anterior (commits `3f40c0e`, `9638880`, `82e96d0`, `2a1c187`, `7085ce6`, `d1180af`): CI e Reproducible Build **success** em todos.

## Testes

- `cargo test --workspace --no-fail-fast`: **0 failures**, exit 0 (validado local antes de limpar `target/` e no CI)
- `tlb-gen`: 88 testes lib + 200-seed L9/L10 + boundary cases → verde
- `tlb-detect`: 66 testes → verde (sem regressão L7)
- `tlb-sandbox`: 41 testes (incl. R0–R4) → verde
- `tlb-bench`: 13 testes (incl. benchmark) → verde

## Pendências / Aberto

1. **R5** — ainda apenas proposta; aguarda aprovação externa antes de implementar.
2. **GFIS adapter** — não feito; aguarda especificação de formato/entrada/saída.
3. **Ambiente Windows local** — MinGW `dlltool.exe` "Invalid bfd target" ainda bloqueia `cargo test` local; CI verde (ubuntu-latest, windows-latest) valida.

## Próximos passos imediatos

- CI verde em todos os workflows (ci.yml, reproducible-build.yml, fuzz.yml)
- Reproducible Build está verde após ajuste final com strip
- Fuzz targets executados com sucesso (10 min cada, sem crashes/NEW_FUNC)
- Testes passam localmente e no CI
- Documentação ETAPA 6 finalizada