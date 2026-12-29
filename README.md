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
(sai como "não verificado").

## Classes estruturais (F1)

- **L1** — feature cuja disponibilidade (`latest`, já limitado por `feature_cutoff`
  quando existir) não respeita a política de comparação no instante da decisão.
- **L2** — modelo: `fit_completion` anterior ao `latest` das entradas (inconsistente),
  `deployed` ausente, `deployed` antes do fim do treino, `fit_completion`/`deployed`
  não respeitando o instante da decisão, ou modelo treinado/implantado depois da decisão.
- **L6** — rótulo (declarado por campo na fonte, nunca pelo nome) usado como feature,
  direta ou indiretamente via operadores.

## Regras de propagação

- Valor derivado herda o **maior** `earliest` e o **maior** `latest` das entradas.
- A checagem usa `latest`.
- Intervalo pontual é válido. Dado ausente é desconhecido e reprova.
- Operadores são resolvidos em ordem topológica; ciclo, id duplicado ou referência
  inexistente é erro de manifesto.
- Operador `opaque` ou de semântica não implementada fica "não verificado", nunca PASS.
- `feature_cutoff`, quando existir, também limita os dados: `latest` efetivo =
  `min(latest, feature_cutoff)`.
- Feature vinda de operador é legítima.

## Certificação

`PASS` só com pelo menos uma decisão, todas verificadas (limpas) e zero violações.

## CLI

```
tlb-cli audit <manifest.json> [--out DIR]
```

Códigos de saída:

- `0` — PASS
- `2` — vazamento ou não verificado
- `1` — erro (manifesto inválido, arquivo inexistente, etc.)

## Limitação conhecida

A ferramenta confia no que o manifesto declara. Disponibilidade, `feature_cutoff`,
`fit_completion`, `deployed` e marcação de rótulo são declarações do usuário e não
são verificadas contra a origem real dos dados.
