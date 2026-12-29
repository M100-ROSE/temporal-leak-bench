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

- **L1** — feature cuja disponibilidade (`latest`, já limitado por `feature_cutoff`
  quando existir) não respeita a política de comparação no instante da decisão.
- **L2** — modelo: `fit_completion` anterior ao `latest` das entradas (inconsistente),
  `deployed` ausente, `deployed` antes do fim do treino, `fit_completion`/`deployed`
  não respeitando o instante da decisão, ou modelo treinado/implantado depois da decisão.
- **L6** — rótulo (declarado por campo na fonte via `role: "label"`, nunca pelo nome)
  usado como feature, direta ou indiretamente via operadores.

## Propagação de rótulos (testada)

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

## CLI (testado)

```
tlb-cli audit <manifest.json> [--out DIR]
```

Códigos de saída:

- `0` — PASS
- `2` — vazamento ou não verificado
- `1` — erro (manifesto inválido, arquivo inexistente, modelo inexistente,
  manifesto sem decisões, etc.)

## Fixtures

Localizadas em `fixtures/refpipes/`:

- `clean_ok.json` — pipeline limpo que deve dar PASS.
- `l1_future.json` — violação L1 (fonte futura).
- `l2_future.json` — violação L2 (modelo futuro).
- `l6_label.json` — violação L6 (rótulo usado como feature).

## Execução de testes

```powershell
cargo test --workspace
```

Suíte atual: 15 testes em `tlb-detect`, 2 em `tlb-lineage`, 1 em `tlb-assurance`,
mais 5 testes de CLI (`tlb-cli/tests/cli_exit_codes.rs`) e 3 em `tlb-core`.
