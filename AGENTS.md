# IdP em Clojure

Este projeto tem repositório Git próprio. Confira a raiz com `git rev-parse --show-toplevel` antes de preparar alterações.

## Documentação

- Mantenha no `README.md` a visão geral e os comandos de uso. Em `docs/`, documente contratos, decisões de arquitetura, configuração, testes e operação que continuem úteis em outra instalação.
- Guarde revisões de agentes, planos de trabalho, prompts, relatórios, cópias de teste e patches em `.local/reviews/`. Use `.local/` para outros artefatos locais, incluindo logs, manifestos gerados e evidências de execução. Não os inclua no Git ou na imagem.
- Ao concluir uma revisão, incorpore apenas as decisões e instruções duráveis aos guias da aplicação. Um checkout novo deve funcionar sem os arquivos de `.local/`.
- Preserve os exemplos de SQL consumidos pelos testes. Confira os links relativos quando mover ou renomear um guia.

## Verificação

- Respeite o limite de 1.000 linhas por arquivo `.clj` em `src/` e `test/`. Separe responsabilidades por namespace.
- Consulte [as regras de arquitetura](docs/aptidao-clojure.md) e [os comandos de regressão](README.md#regressão-clojure). Use dados sintéticos e banco descartável para integração.
