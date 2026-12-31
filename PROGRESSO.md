# PROGRESSO — temporal-leak-bench

## Último commit
- `1f31105` — docs: add PROGRESSO.md with Etapa 1 status and environment blocker
- `7834e64` — refactor: remove gen_seed_test macro and generated seed tests (Etapa 1)

## Etapa 1 — correções
- Removida a macro `gen_seed_test!` e todas as chamadas em `tlb-gen/src/lib.rs`.
- `cargo test -p tlb-gen --no-fail-fast`: **81 passed; 0 failed**.

### Pendente / não verificado
- `L7`: ainda é necessário ajustar o par limpo/vazado com `role: "label"` na mesma
  fonte, mudando apenas `latest` (50 vs 150) e esperar L6 no caso limpo.
- `L5`: ainda é necessário montar a cadeia de vintages em diretório temporário,
  carregada pelo mesmo caminho da CLI (`--vintages`), variando apenas a data de
  publicação e incluindo o veredito no expected.

## Bloqueio de ambiente
`cargo test --workspace --no-fail-fast` falha ao compilar `windows-sys` porque
o `dlltool.exe` do MinGW disponível em `C:\MinGW\bin\dlltool.exe` retorna
`Invalid bfd target`. Sem correção do toolchain MinGW (ou instalação de um
MinGW-w64 atualizado / Visual Studio Build Tools), os crates que dependem de
`windows-sys` não compilam neste ambiente.

Por causa desse bloqueio, o commit não foi enviado ao GitHub (regra: não fazer
push com teste falhando).

## Etapas 2 a 5
Não iniciadas / não verificadas nesta execução:
- Etapa 2 — L9/L10 e comparação de 200 sementes por classe.
- Etapa 3 — benchmark com métricas, wilson, casos difíceis e aviso de autoria.
- Etapa 4 — CI GitHub Actions, cargo-fuzz e build reprodutível.
- Etapa 5 — documentação final (README/ROADMAP).
