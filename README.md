# temporal-leak-bench

Benchmark e auditor estrutural de vazamento temporal (look-ahead bias) em pipelines de decisão.

## Definição de vazamento

Há vazamento quando uma decisão depende, direta ou indiretamente, de informação
que não estava disponível no instante da decisão.

Seja `time` o instante da decisão e `latest` o fim da janela de disponibilidade de
uma informação (dado, operador derivado, modelo, rótulo):

- `comparison = "strict"`: a informação precisa ter `latest < time`.
- `comparison = "weak"`: a informação precisa ter `latest <= time`.

Se não for possível provar que a condição vale, o resultado **não é PASS**
(sai como "não verificado" ou código de saída 2).

## Classes estruturais (F1)

- **L1** - feature cuja disponibilidade (`latest`, já limitado por `feature_cutoff`
  quando existir) não respeita a política de comparação no instante da decisão.
- **L2** - modelo: `fit_completion` anterior ao `latest` das entradas (inconsistente),
  `deployed` ausente, `deployed` antes do fim do treino, `fit_completion`/`deployed`
  não respeitando o instante da decisão, ou modelo treinado/implantado depois da decisão.
- **L6** - rótulo (declarado por campo na fonte via `role: "label"`, nunca pelo nome)
  usado como feature, direta ou indiretamente via operadores.

## Classes estruturais (F2)

- **L3** - disponibilidade de feature em cenário de normalização contaminada:
  intervalo fechado com limite superior que viola a política ou o
  `feature_cutoff` -> `Violation`; intervalo ausente/desconhecido ->
  `Indeterminate` (nunca CertifiedSafe).
- **L5** - vintages/revisões (invariante I5). Séries revisáveis são declaradas em
  `manifest.vintages`. Para cada decisão que referencia uma série revisável:
  se a revisão de maior `release_time` cujo intervalo cobre `t` foi liberada
  depois do deadline (`feature_cutoff` ou `time`) -> `StructuralProof`; cadeia
  ausente ou sem revisão cobrindo `t` -> `Indeterminate` (nunca CertifiedSafe).
- **L7** - rótulo consumido como feature: disponibilidade viola a política ->
  `Violation`; intervalo do rótulo desconhecido -> `Indeterminate`.
- **L8** - entrada de modelo com limite superior após o instante da decisão ->
  `Violation`; entrada sem intervalo resolvível -> `Indeterminate`.
- **L9** - auditoria de protocolo experimental: cruza decisões com o
  `ProtocolLog` (jsonl). Evento de fit/deploy depois da decisão ou deploy antes
  do fit -> `Violation`; eventos ausentes para o modelo -> `Indeterminate`.
- **L10** - implementada por evidência quando `--evidence DIR` fornece bundle
  verificado; cada lookup declara `strict_as_of` ou `latest_wins`. `strict_as_of`
  só considera fatos com `release_time <= deadline` (senão `Indeterminate`);
  `latest_wins` escolhe o maior `release_time` e dá `Violation` se
  `> deadline` (senão limpo). Sem lookup declarado para a feature, L10 não
  emite nada; não usa contagem de entradas. Fixtures sem evidência exercitam a
  semântica L3.

## Vintages e revisões (F2)

`tlb-dataset` guarda séries bitemporais como cadeias de revisões
`(release_time, valid_interval, value)`. As cadeias são carregadas de um
diretório com arquivos `chain_<source_id>.json` via `--vintages DIR`.
Arquivos `chain_*.json` inválidos (JSON malformado ou erro de leitura) fazem o
carregamento falhar com erro explícito (o CLI sai com código 1); entradas fora
desse padrão e subdiretórios são ignorados. Diretório inexistente resulta em
store vazio (L5 `Indeterminate`). `tlb-protocol` carrega logs de protocolo em
JSON Lines com eventos tipados (`data_release`, `model_fit`, `model_deploy`,
`decision`, `label_release`, `other`).

## Propagaçao de rótulos (testada)

Um valor derivado herda a marca de rótulo (`role: "label"`) de qualquer entrada
transitiva via operadores. Uma fonte marcada como rótulo não pode ser usada como
feature nem aparecer indiretamente nas decisões.

## feature_cutoff (testada)

Quando existe, `feature_cutoff` também limita os dados: `latest` efetivo =
`min(latest, feature_cutoff)`. Ele não reduz `latest` para permitir a decisão;
se `latest > cutoff`, a decisão viola a política (L1).

## fit_completion e deployed (testados)

O modelo deve ter `fit_completion` e `deployed` consistentes com o instante da
decisão:

- `fit_completion` não pode ser depois da decisão (strict: `fit_completion < time`;
  weak: `fit_completion <= time`).
- `deployed` deve existir e não pode ser depois da decisão.
- `deployed` não pode ser antes de `fit_completion`.

## Contrato I6 (testado)

Todo `feature` usado em decisões deve corresponder a um id existente entre
sources, operators ou models.

## Validação estrita e certificação

- `schema_version` deve ser `1` na validação de linhagem.
- Campos desconhecidos no manifesto e no log de protocolo são rejeitados.
- `Assurance::certify_with_store` permite certificar usando cadeias de vintages
  carregadas.

## Execução isolada em WebAssembly (F3)

A crate `tlb-sandbox` executa um módulo WebAssembly (binário `.wasm` ou texto
WAT) dentro do Wasmtime, sem WASI e sem acesso a relógio, rede, arquivos ou
gerador aleatório. O único import disponível é a função `read`
(qualquer nome de módulo, tipicamente `env`), que recebe um índice 0-based em
`manifest.sources`. O contrato canônico é `read(i32) -> i64`: cada source pode
declarar um `value` opcional numérico (`SourceDecl.value`); quando o acesso é
permitido e a source tem `value`, `read` retorna o `value` como `i64`. Se a
source declarada for permitida mas não tiver `value`, a execução falha com
`SandboxError::Execution` e saída 1, sem gerar relatório (nunca lê `0`). Quando o
acesso é recusado, `read` retorna o sentinela `i64::MIN` (`READ_REFUSED`), sem
trap. A recusa nunca interrompe o módulo. Por compatibilidade com módulos e
fixtures antigos, a assinatura legada `read(i32) -> i32` também é aceita,
mantendo o comportamento antigo (`1` permitido / `0` recusado). Qualquer outra
assinatura ou importação é rejeitada.

Classificação de cada chamada a `read`:

- índice inválido ou fonte não declarada para a decisão -> `Undeclared`. As
  fontes declaradas incluem `decision.features` e as sources alcançadas
  transitivamente pelos `inputs` de operadores referenciados nas features
  (qualquer `kind`, com tratamento de ciclos);
- fonte declarada que falha em `verify_feature_availability` (política
  strict/weak e `feature_cutoff`, mesma regra da F1) -> `Unavailable`;
- caso contrário -> `Allowed`.

Qualquer acesso com status diferente de `Allowed` é vazamento. O relatório
continua válido mesmo que o módulo ignore a recusa (sentinel `i64::MIN` no
contrato canônico ou `0` no legado) e retorne normalmente: nesse caso a saída
permanece 2. Importação desconhecida, import de tipo não-função, assinatura
errada de `read`, mais de uma importação, export
ausente, loop infinito ou qualquer erro de carga/execução do módulo viram erro
`SandboxError` e saída 1, sem gerar relatório.

Cada decisão roda em um `Store`/instância novos, então estado global e memória
linear do módulo não sobrevivem entre decisões. Os limites, aplicados via
`StoreLimitsBuilder`, são: `FUEL_LIMIT` (1_000_000 unidades de fuel),
`MEMORY_LIMIT_BYTES` (16 MiB de memória linear), `TABLE_ELEMENT_LIMIT`
(10_000 elementos por tabela), `MEMORY_COUNT_LIMIT` (4 memórias),
`TABLE_COUNT_LIMIT` (4 tabelas) e `INSTANCE_COUNT_LIMIT` (4 instâncias por
store). `memory.grow`/`table.grow` acima do limite retornam `-1` (sem trap);
memória ou tabela inicial acima do limite falha na instanciação (saída 1).
Antes de executar qualquer decisão, a função exportada é validada (precisa
existir, ser função, sem parâmetros e retornar nada ou `i32`), de modo que um
manifesto com 0 decisões e export ausente/inválido também falha fechado com
erro `Execution`.

API pública resumida: `Sandbox::new`, `Sandbox::load_module`,
`Sandbox::audit_manifest`, `Sandbox::audit_manifest_with_function`,
`SandboxModule::audit_manifest`, `SandboxModule::audit_manifest_with_function`,
`SandboxReport` (`exit_code`, `has_leaks`, `passed`, `total_accesses`),
`AccessStatus` e `SandboxError` (`exit_code`, `Display`).

**Limitação conhecida (obrigatória)**: um número calculado com dados futuros e
gravado como constante dentro do módulo WASM **não** é detectado, porque o
sandbox só observa chamadas a `read`. O teste
`known_limitation_baked_constant_from_future_data_is_not_detected` em
`tlb-sandbox` declara uma fonte futura, mas o módulo retorna a constante `200`
sem chamar `read` e a auditoria sai com 0 (PASS). Isso é uma limitação
conhecida da abordagem, não um bug.

Nota sobre o fix do bug L2: um modelo treinado em fonte com `availability`
nula (`earliest`/`latest` nulos) agora é flagrado pelo L2 (`Violation`), e o CLI
sai com código 2. Testes:
`l2_model_trained_on_source_without_availability_is_not_safe` (em `tlb-detect`)
e `tlb-cli/tests/f3_bug_null_model.rs`.

## Pendências da Etapa 1 (testadas)

- Ler fonte sem `value` no contrato canônico `read(i32) -> i64` falha com
  `SandboxError::Execution` e saída 1, sem `report.json`:
  `tlb-sandbox/tests/e1_missing_value.rs` e
  `tlb-cli/tests/e1_pending.rs::canonical_read_of_source_without_value_exits_1_without_report`.
- Operador não implementado (direto ou via `derive`) sai apenas como não
  verificado (`L3 Indeterminate`), sem L1 `FAIL`:
  `tlb-detect/tests/e1_unimplemented_operator.rs` e
  `tlb-cli/tests/e1_pending.rs::unimplemented_operator_output_has_no_fail_only_not_verified`.
- `experiments/normalizacao/` contém `manifest.json` com seis preços em
  centavos e horários, README com a regra `comprar se z < -1 às 10h` e tabela
  vazia, sem módulos WAT:
  `tlb-cli/tests/e1_pending.rs::experiments_normalizacao_has_six_prices_rule_empty_table_and_no_wat`.

## Evidência endereçada por conteúdo

- Bundle em `<root>/<sha256>/` com `chain.json` canônico compacto
  (`schema_version`, `entries` com `path`/`sha256`/`prev_hash`/`entry_hash`
  encadeados por SHA-256 e `lookups`).
- Arquivos planos dentro do bundle (subdiretórios rejeitados); o basename do
  diretório deve ser exatamente o endereço SHA-256 de `chain.json`.
- `chain.json` em forma canônica detecta alteração de 1 byte (nova linha ou
  payload); `verify_bundle` rejeita arquivo faltando/extra, path inseguro e
  alteração de byte.
- Comando offline: `tlb-cli verify-evidence <DIR>` — sucesso imprime
  `Evidence OK: <address>` e sai 0; erro imprime
  `Evidence verification failed: ...` e sai 1.
- No `audit`, a flag `--evidence DIR` verifica o bundle antes dos detectores;
  falha com código 1 e sem gerar relatório se inválido; instala a evidência no
  `DatasetStore`.
- Cada lookup declara `strict_as_of` ou `latest_wins`. `strict_as_of` só USA
  fatos com `release_time <= deadline` (senão `Indeterminate`); `latest_wins`
  usa o maior `release_time` e dá `Violation` se `> deadline` (senão limpo).
  Contagem de entradas nunca é usada como heurística.
- Sem lookup declarado para a feature, L10 não emite nada; preserva fixtures que
  não usam evidência.

## Fit com escopo declarado

- `kind: "fit"` com `inputs` não vazio (escopo) gera o parâmetro sintético
  `<id>::param` no grafo de linhagem: hull dos inputs, com `hi` ampliado por
  `closed_at` quando presente.
- `kind: "transform"` que consome esse parâmetro direta ou transitivamente via
  transforms tem intervalo resolvido.
- `fit` sem inputs e outros consumos continuam não resolvidos (L3 `Indeterminate`).
- Se `closed_at` existir e algum input do escopo tiver `hi` finito maior que
  `closed_at`, o parâmetro está contaminado por dado tardio; toda decisão que
  depende do transform recebe `L1 Violation`, mesmo que o instante da decisão
  seja depois do dado.

## CLI (testado)

```
tlb-cli audit <manifest.json> [--out DIR] [--vintages DIR] [--protocol-log FILE] [--evidence DIR] [--wasm FILE] [--wasm-function NAME]
tlb-cli verify-evidence <DIR>
tlb-cli --help | -h
tlb-cli --version
```

- `--out DIR` - diretório de saída do `report.json` e do `report.md` (markdown
  com cabeçalho, resumo de findings e lista de findings).
- `--vintages DIR` - diretório com cadeias `chain_<id>.json` (habilita L5).
- `--protocol-log FILE` - log de protocolo jsonl (sobrepõe
  `manifest.protocol_log.path`; habilita L9).
- `--evidence DIR` - bundle de evidência verificado offline (habilita L10);
  bundle inválido faz o CLI sair com código 1 sem gerar relatório.
- `--wasm FILE` - opcional; executa o módulo WebAssembly/WAT para cada decisão
  do manifesto. Cada decisão com algum acesso `!= Allowed` gera um finding
  `WASM` com veredito `Violation` (ex.: `Finding WASM: FAIL (d1)`) e força
  saída 2.
- `--wasm-function NAME` - opcional; nome da função exportada executada por
  decisão (default `decide`). Exige `--wasm`.
- `verify-evidence <DIR>` - verifica um bundle de evidência offline; sai 0
  quando válido e 1 quando qualquer byte/arquivo estiver alterado.
- `--help` / `-h` - imprime o usage no stdout e sai com código 0.
- `--version` - imprime `tlb-cli <versão>` no stdout e sai com código 0.

Exemplos:

```powershell
tlb-cli audit fixtures/refpipes/clean_ok.json --wasm fixtures/refpipes/wasm_read_source0.wat --out out
tlb-cli audit fixtures/refpipes/l1_future.json --wasm fixtures/refpipes/wasm_ignore_refusal.wat --out out
tlb-cli audit manifest.json --wasm policy.wat --wasm-function run --out out
tlb-cli audit manifest.json --evidence bundle_dir --out out
tlb-cli verify-evidence bundle_dir
```

Comportamento dos códigos de saída ao usar `--wasm`: `0` quando o sandbox e os
demais checks não encontram vazamento; `2` quando há finding `WASM` `Violation`
(ou demais violações/indeterminados); `1` em erro de leitura, carga ou execução
do módulo (`Sandbox error: ...` no stderr), inclusive import desconhecido e
loop.

Além do relatório, a execução imprime no stdout uma linha determinística por
finding, na ordem do relatório:

- com `decision_id`: `Finding {class}: {verdict} ({decision_id})`
  (ex.: `Finding L3: FAIL (dec1)`);
- sem `decision_id`: `Finding {class}: {verdict}` (ex.: `Finding L3: IND`).

Quando não há findings, nenhuma linha `Finding` é impressa.

Códigos de saída:

- `0` - PASS (ou `--help`/`-h`/`--version`)
- `2` - vazamento ou não verificado (`Violation`, `StructuralProof` ou
  `Indeterminate`)
- `1` - erro (manifesto inválido, arquivo inexistente, modelo inexistente,
  manifesto sem decisões, cadeia `chain_*.json` inválida em `--vintages`,
  bundle de evidência inválido em `--evidence`, flag duplicada, valor vazio
  para flag ou argumento não-UTF8, etc.)

## Blindagem e desempenho

- **Lints e perfil de build**: `unsafe_code = "forbid"` via workspace lints
  (`[lints] workspace = true` em todas as crates); perfil release com
  `lto = "thin"` e `codegen-units = 1`.
- **Leitura e escrita seguras**: leitura limitada de arquivos
  (`read_text_limited`: 16 MiB para manifesto/chain, 256 MiB para log de
  protocolo) e escrita atômica (`write_text_atomic`) dos relatórios, logs e
  cadeias.
- **Validações estritas**: ids vazios ou só com whitespace são rejeitados na
  linhagem; ids derivados de arquivos `chain_*.json` são validados; eventos de
  protocolo sem `id`/`subject` são rejeitados; `id` duplicado é rejeitado; o CLI
  rejeita flags duplicadas e valores vazios e trata argumentos não-UTF8 sem
  panic.
- **Otimizações de desempenho**: intervalos, labels e índice de modelos são
  computados uma vez por auditoria; BFS em `label_ids`; `topological_order` sem
  busca O(n²); auditoria L9 agrupada por subject.
- **Benchmark real**: `tlb-bench::measure_audit_fixtures(iterations)` mede a
  execução real de `StructuralDetector::run_checks` sobre as fixtures
  (`BenchSummary { iterations, fixtures, total_findings, elapsed_ms }`).

## Fixtures

Localizadas em `fixtures/refpipes/`:

- `clean_ok.json` - pipeline limpo que deve dar PASS.
- `l1_future.json` - violação L1 (fonte futura).
- `l2_future.json` - violação L2 (modelo futuro).
- `l6_label.json` - violação L6 (rótulo usado como feature).
- `l3_clean.json`, `l3_positive.json`, `l3_ambiguous.json` - L3.
- `l5_vintage_clean.json`, `l5_vintage_positive.json`,
  `l5_vintage_ambiguous.json` + `vintages/chain_clean_series.json`,
  `vintages/chain_leak_series.json` - L5 (usar `--vintages fixtures/refpipes/vintages`).
- `l7_clean.json`, `l7_positive.json`, `l7_ambiguous.json` - L7.
- `l8_clean.json`, `l8_positive.json`, `l8_ambiguous.json` - L8.
- `l9_clean.json`, `l9_positive.json`, `l9_ambiguous.json` +
  `protocol_l9_clean.jsonl`, `protocol_l9_positive.jsonl`,
  `protocol_l9_ambiguous.jsonl` - L9 (usar `--protocol-log`).
- `l10_clean.json` (derive com fonte a tempo, PASS), `l10_positive.json`
  (operador `conditional` usado como feature, L3 `Indeterminate`),
  `l10_ambiguous.json` (derive com uma fonte sem `availability`, feature
  usada, L3 `Indeterminate`) - sem evidência, L10 não é emitida; com
  `--evidence DIR` a L10 atua sobre os lookups declarados.
- `wasm_read_source0.wat` - módulo WASM que chama `read(0)` e devolve o
  resultado (PASS com `clean_ok.json`).
- `wasm_ignore_refusal.wat` - módulo WASM que ignora a recusa de `read(0)` e
  devolve `7` (saída 2 com `l1_future.json`, finding `WASM` para `dec1`).

## Execução de testes

```powershell
cargo test --workspace
```

Suíte atual (316 testes): 66 em `tlb-detect` (55 de lib + 1 em
`tlb-detect/tests/e1_unimplemented_operator.rs` + 10 em
`tlb-detect/tests/e2_fit_l10.rs`), 41 em `tlb-sandbox` (36 de
lib + 1 em `tlb-sandbox/tests/e1_missing_value.rs` + 2 em
`tlb-sandbox/tests/f3_host_values.rs` + 2 em
`tlb-sandbox/tests/f3_feature_reachability.rs`), 21 em
`tlb-lineage`, 14 em `tlb-assurance`, 22 em `tlb-protocol`, 17 em
`tlb-dataset` (11 de lib + 6 em `tlb-dataset/tests/e2_evidence.rs` +
2 em `tlb-dataset/tests/f5_fuzz.rs`), 22 em `tlb-core`, 10 em `tlb-contract`,
9 em `tlb-manifest`, 10 em `tlb-report`, 8 em `tlb-refpipes`, 3 em
`tlb-adversarial`, 13 em `tlb-bench` (7 originais + 3 SBOM + 3 gen), 3 de lib
em `tlb-cli`, 18 de CLI em `tlb-cli/tests/cli_errors.rs`, 5 em
`tlb-cli/tests/cli_exit_codes.rs`, 3 em `tlb-cli/tests/e1_pending.rs`, 6 em
`tlb-cli/tests/f2_flags.rs`, 1 em `tlb-cli/tests/f3_bug_null_model.rs`, 10 em
`tlb-cli/tests/f3_wasm_cli.rs`, 4 em `tlb-cli/tests/f3_derive_many_sources.rs`
e 4 em `tlb-cli/tests/e2_cli.rs`.

## Novas funcionalidades (F4 e F5)

- **F4 — Gerador de casos e métricas**: crate `tlb-gen` com `generate()`,
  `commit_reveal()`, `compute_metrics()`, `wilson_interval()`. Testes: 10 testes
  determinísticos (geração idêntica por semente, detecção de L1/L3/L3,
  commit-reveal estável, cálculos de métricas). Classes cobertas: Clean,
  Leaked, Ambiguous. Arquivos: `tlb-gen/src/lib.rs`, `tlb-gen/Cargo.toml`.

- **F5 — Fuzzing, auditoria e reprodução**:
  - Fuzzing seeded (mutação determinística) em manifestos (`tlb-manifest/tests/f5_fuzz.rs`),
    logs de protocolo (`tlb-protocol/tests/f5_fuzz.rs`) e cadeias de evidência
    (`tlb-dataset/tests/f5_fuzz.rs`).
  - `deny.toml` na raiz para auditoria `cargo-deny`/`cargo-audit`.
  - `tlb-bench::emit_sbom` + `scripts/make-sbom.ps1` para geração de SBOM.
  - Guia de reprodução: `cargo test --workspace`, `cargo clippy`,
    `cargo fmt --all --check`, verificação `git diff --exit-code Cargo.lock`.

## Pendências (F6 — GFIS adapter)

O adaptador GFIS (`tlb-gfis`) ainda aguarda especificação de formato de entrada,
saída e esquema JSON da API GFIS. Conforme ROADMAP.

## Início rápido (zero-start)

Com uma única linha de comando, a partir da raiz do repositório:

```bash
cargo build --release && cargo test --workspace
./target/release/tlb-cli audit fixtures/refpipes/clean_ok.json --out out
```

Para rodar o benchmark de resumo (`tlb-bench::emit_benchmark_summary`) via CLI:

```bash
cargo run -p tlb-cli -- benchmark
```

## Benchmark real e limites

O benchmark `tlb-bench::emit_benchmark_summary` gera casos com 200 sementes
por classe (Clean e Leaked), executa o detector e reporta métricas por
classe. Abaixo o resultado observado (200 sementes; cada Leaked produz o
esperado e cada Clean não produz; `tn` = decisões avaliadas não esperadas nem
detectadas).

| Classe | tp | fp | fn | tn | precision | recall | fpr | fdr | wilson (precision) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| L1 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L2 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L3 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L5 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L6 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L7 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L8 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L9 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |
| L10 | 200 | 0 | 0 | 1000 | 1.000 | 1.000 | 0.000 | 0.000 | [0.000, 1.000] |

Observação: o benchmark é sintético – ele usa o próprio código-fonte do
repositório como gerador e detectores; não prova nada sobre sistemas reais e
não possui revisão externa.

O build reproduzível compara binários após aplicar `strip --strip-all` nas duas
direções (`build-a` / `build-b`) antes da comparação de hashes SHA-256.

Limites aplicados no repositório:

- Leitura de arquivo limitada: manifesto/chain 16 MiB; log de protocolo 256 MiB.
- Escrita de relatórios e logs via `write_text_atomic`.
- Validações estritas de ids, campos desconhecidos e eventos de protocolo.
- Sandbox (WebAssembly): `FUEL_LIMIT` 1_000_000, `MEMORY_LIMIT_BYTES` 16 MiB,
  `TABLE_ELEMENT_LIMIT` 10_000, contadores máx. 4 memórias/tabelas/instâncias.
- Limitação conhecida: constante futura gravada no módulo WAT não é detectada
  (o sandbox observa apenas chamadas a `read`).
