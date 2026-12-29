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

## Regras de propagação (testadas)

- Valor derivado herda o **maior** `earliest` e o **maior** `latest` das entradas.
- A checagem usa `latest` (ou `hi` do intervalo).
- Intervalo pontual é válido. Dado ausente é desconhecido e reprova.
- Operadores são resolvidos em **ordem topológica**; ciclo, id duplicado ou referência
  inexistente é erro de manifesto (saída 1 na CLI).
- Operador `opaque` ou de semântica não implementada fica "não verificado", nunca PASS.
- `feature_cutoff`, quando existir, também limita os dados: `latest` efetivo =
  `min(latest, feature_cutoff)`.
- Feature vinda de operador é legítima.

## Certificação (testada)

`PASS` só com pelo menos uma decisão, todas verificadas (limpas) e zero violações.
Manifesto sem decisões dá erro (saída 1).

## CLI (testado)

```
tlb-cli audit <manifest.json> [--out DIR]
```

Códigos de saída:

- `0` — PASS
- `2` — vazamento ou não verificado
- `1` — erro (manifesto inválido, arquivo inexistente, modelo inexistente, etc.)

## Limitação conhecida

A ferramenta confia no que o manifesto declara. Disponibilidade, `feature_cutoff`,
`fit_completion`, `deployed` e marcação de rótulo são declarações do usuário e não
são verificadas contra a origem real dos dados.

## Testes (F1)

Foram adicionados 8 testes de bug específicos (decision time = 100, strict):

1. **bug1**: `feature_cutoff=50` não pode reduzir `latest`; deve exigir ambas as
   condições `latest <= decision_time` E `latest <= cutoff`. Fonte [0,80] com
   cutoff=50 deve vazar (L1 Breached).

2. **bug2**: Modelo com `fit_completion=50` sobre fonte [200,300] deve vazar (L2).
   Checa entradas do modelo, inclusive via operadores.

3. **bug3**: `deployed` anterior a `fit_completion` deve reprovar (L2 Breached).

4. **bug4**: `fit_completion=100` com decisão em `t=100` em strict deve reprovar
   (L2 Breached).

5. **bug5**: Decisão que cita modelo inexistente deve dar erro de validação
   (saída 1 da CLI / `Lineage::validate` retorna Err).

6. **bug6**: Manifesto sem decisões não pode dar PASS (certify retorna Err).

7. **bug7**: Valor derivado de fonte pontual [10,10] deve passar (não vazar).

8. **bug8**: Cadeia de 3 operadores em ordem inversa deve passar usando
   **ordem topológica** (em vez das antigas 2 passadas iterativas).

Além dos 8 bugs acima, os testes originais cobre 7 casos que devem reprovar
(L1/L2/L6 Breached) e 3 controles que devem passar (fonte direta, z-score,
modelo treinado/implante antes da decisão).

## Execução de testes

```powershell
$env:PATH = "C:\Users\kaike\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin;$env:PATH"
Set-Location "C:\Users\kaike\Desktop\temporal-leak-bench"
cargo test -p tlb-detect    ;# 15 testes (10 originais + 5 novos bugs)
cargo test -p tlb-lineage   ;# bug5 + bug8 (ordem topológica)
cargo test -p tlb-assurance ;# bug6 (sem decisões -> erro)
```