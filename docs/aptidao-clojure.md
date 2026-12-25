# Verificações de arquitetura

Análise estática com o clj-kondo do alias `:lint` e o reader do Clojure. Não inicia servidor, banco, contêiner nem navegador.

## Comandos

```sh
bash scripts/aptidao.sh                      # projeto atual
bash scripts/aptidao.sh --self-test          # 9 exemplos sintéticos
bash scripts/aptidao.sh --fixture <nome>     # um exemplo, com o código de saída real
bash scripts/aptidao.sh --only-src <raiz>    # só fontes; não avalia entradas nem deps.edn
```

Saída: `0` aprovado, `1` violação, `2` análise impossível (sintaxe inválida, fonte ausente, uso incorreto). Uma falha ao carregar o próprio verificador sai com `1`.

Na rotina, antes da regressão:

```sh
bash scripts/aptidao.sh && clojure -M:test && clojure -M:test-integration
```

Não use `clojure -A:lint -M <arquivo>`: os `:main-opts` do alias são herdados, o clj-kondo imprime a ajuda e sai `0` sem verificar nada. O script reaproveita apenas o classpath.

## O que é verificado

| Regra | Reprova quando |
| --- | --- |
| `ciclo` | namespaces de `src` e `test` se requerem em ciclo |
| `regra-pura-alcanca-adaptador` | uma função da lista alcança, direta ou transitivamente, JDBC, Ring, I/O, `System`, processo, socket, Argon2 ou impressão |
| `regra-pura-ausente` | uma função da lista deixa de existir |
| `entrada-cruzada` | a unidade carrega a suíte SQL ou a fixture de navegador, ou a SQL carrega a fixture |
| `entrada-dependencia` | há biblioteca de navegador no classpath de uma suíte, ou Testcontainers no da unidade |
| `entrada-e2e` | o classpath ou uma string dos namespaces carregados aponta para `e2e/` |
| `unidade-usa-banco` | um namespace de teste carregado pela unidade usa `DriverManager` ou Testcontainers |
| `entrada-ausente`, `produto-inclui-testes` | o alias perde o namespace principal, ou `test` entra em `:paths` |

A lista de funções puras está em `test/architecture/aptidao.clj` (`project-pure-rules`). Uma regra nova precisa entrar nela para ser vigiada.

## Alcance

**Não há núcleo puro isolado.** `normalize-email` está em `auth`, `validate-name` e `parse-id` em `realms`, `failure-kind` em `db`, as regras de origem em `server`. Esses namespaces também contêm JDBC, Jetty, Hikari ou Argon2. A verificação é por função; a unidade continua carregando essas bibliotecas, e `db` configura loggers ao ser carregado.

A única matriz SQL fica em `test/fixtures/grants.sql`. A suíte Testcontainers, o E2E de navegador e imagem e a receita operacional leem esse caminho neutro; `test/e2e` não participa da entrada da suíte.

## Limites

- Não é prova dinâmica: não demonstra que as suítes passam, nem que a unidade roda sem rede ou banco. Isso exige executá-las nessas condições.
- Não enxerga `ns-resolve`, `requiring-resolve`, `eval`, reflexão, funções passadas como argumento de fora do projeto, nem caminhos montados por concatenação ou lidos do ambiente.
- A detecção de adaptadores é uma lista explícita; uma biblioteca nova de I/O precisa ser acrescentada.
- Interop de instância sem classe explícita no código (`(.getConnection ds)`) não é identificado.
- O `Dockerfile`, os scripts shell e o E2E não são analisados.
