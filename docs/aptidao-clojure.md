# Verificações de arquitetura

Análise estática com o clj-kondo do alias `:lint` e o reader do Clojure. Não inicia servidor, banco, contêiner nem navegador.

## Comandos

```sh
bash scripts/aptidao.sh                      # projeto atual
bash scripts/aptidao.sh --metrics            # tabela TSV por namespace de src
bash scripts/aptidao.sh --self-test          # exemplos sintéticos, inclusive caminhos diretos e indiretos por símbolo
bash scripts/aptidao.sh --fixture <nome>     # um exemplo, com o código de saída real
bash scripts/aptidao.sh --only-src <raiz>    # só fontes; não avalia entradas nem deps.edn
```

Saída: `0` aprovado, `1` violação, `2` análise impossível (sintaxe inválida, fonte ausente, uso incorreto). Uma falha ao carregar o próprio verificador sai com `1`.

Na rotina, antes da regressão:

```sh
bash scripts/aptidao.sh && clojure -M:test && clojure -M:test-integration
```

Não use `clojure -A:lint -M <arquivo>`: os `:main-opts` do alias são herdados, o clj-kondo imprime a ajuda e sai `0` sem verificar nada. O script reaproveita apenas o classpath.

## Como decidir onde investigar

Use `--metrics` antes e depois de uma mudança e compare as linhas por namespace. O relatório é informativo e tem ordem estável. Execute o comando sem argumentos para verificar as regras que podem reprovar o projeto.

| Colunas | O que medem | Decisão |
| --- | --- | --- |
| `funcoes`, `publicas` | Funções definidas com `defn` ou `defn-` e quantas são públicas | Rever se as novas funções precisam fazer parte do contrato |
| `consumidores`, `dependencias` | Quantos módulos internos dependem deste e de quantos ele depende diretamente, sem contar testes e bibliotecas | Conferir o impacto nos consumidores e investigar novas dependências entre áreas |
| `grupos`, `maior_grupo` | Grupos de funções ligadas por referências locais em qualquer direção e tamanho do maior grupo. Uma função isolada forma um grupo | Investigar se grupos que evoluem separadamente têm responsabilidades distintas |

A conectividade é apenas um indício de coesão e não há limite numérico de aprovação.

## O que é verificado

| Regra | Reprova quando |
| --- | --- |
| `tamanho-clj` | um arquivo `.clj` em `src` ou `test` ultrapassa 1.000 linhas, incluindo comentários e linhas em branco |
| `entrada-jdbc` | HTTP ou CLI dependem diretamente de JDBC ou usam as classes de acesso ao banco verificadas |
| `entrada-sql` | HTTP ou CLI contêm um comando SQL literal reconhecido |
| `dependencia-invertida` | um módulo interno de `src` importa HTTP ou CLI |
| `ciclo` | namespaces de `src` e `test` se requerem em ciclo |
| `regra-pura-alcanca-adaptador` | uma função da lista alcança, direta ou transitivamente, JDBC, Ring, I/O, `System`, processo, socket, Argon2 ou impressão |
| `regra-pura-ausente` | uma função da lista deixa de existir |
| `entrada-cruzada` | a unidade carrega a suíte SQL ou a fixture de navegador, ou a SQL carrega a fixture |
| `simbolo-permitido-ausente` | um caminho autorizado de entrada HTTP, CLI ou inicialização deixa de alcançar a operação contratada |
| `simbolo-proibido-alcancado` | um caminho por símbolo, inclusive intermediário, cruza uma fronteira proibida; a mensagem mostra o caminho exato |
| `entrada-dependencia` | há biblioteca de navegador no classpath de uma suíte, ou Testcontainers no da unidade |
| `entrada-e2e` | o classpath ou uma string dos namespaces carregados aponta para `e2e/` |
| `unidade-usa-banco` | um namespace de teste carregado pela unidade usa `DriverManager` ou Testcontainers |
| `entrada-ausente`, `produto-inclui-testes` | o alias perde o namespace principal, ou `test` entra em `:paths` |

### Tamanho dos arquivos

O comando padrão informa o caminho, a contagem e o limite de cada arquivo que exceder 1.000 linhas. Com `--only-src`, a regra se restringe a `src`. Uma quebra CRLF conta como uma quebra e a última linha conta mesmo sem quebra final. Os exemplos `clj-no-limite`, `clj-acima` e `clj-acima-src` cobrem 1.000 e 1.001 linhas. Ao dividir um arquivo, agrupe funções ou testes por responsabilidade.

### Fronteira entre entradas e persistência

As regras valem para `poc-idp.server`, `poc-idp.cli` e seus subnamespaces. A entrada interpreta o pedido e traduz o resultado. O módulo de cada caso de uso controla a transação. A CLI pode iniciar o servidor e ambas as entradas podem chamar funções que usam JDBC internamente.

Por exemplo, HTTP e CLI compartilham `realms/find-by-id`. O servidor converte o resultado de `db/ready?` em 200 ou 503. A CLI chama `db/require-operator!` antes de executar os comandos protegidos. Capturar `SQLException` para traduzir erros continua permitido.

A verificação usa os símbolos resolvidos pelo clj-kondo e também lê strings Clojure, ignorando comentários. O teste de SQL é uma heurística pelo início da string, como `SELECT` ou `INSERT INTO`. Pode sinalizar texto comum com esse início e deixar passar SQL montado em tempo de execução. Os exemplos `sql-http`, `jdbc-cli` e `entrada-sem-sql` exercitam a fronteira com e sem desvio.

A lista de funções puras está em `test/architecture/aptidao.clj` (`project-pure-rules`). Uma regra nova precisa entrar nela para ser vigiada.

Os contratos por símbolo também ficam em `test/architecture/aptidao.clj`. Eles verificam que `server/handler` alcança autenticação, delegação e o lock compartilhado; que a CLI alcança operações de operador, provisionamento, migração e ciclo de vida do realm; e que `cli/-main` pode iniciar o servidor e chega à escrita delegada pelo caminho `serve`. O handler HTTP não pode alcançar diretamente nem via helper `operator-write!`, `set-user-active!`, `set-active!`, `provision!` ou `migrate!`. Há seis autocontroles separados: acesso HTTP direto e indireto para cada uma das três primeiras operações; cada controle usa a regra real de `server/handler` e falha se sua proibição específica for removida. Controles positivos preservam CLI administrativa e `serve` delegado. Também há caso puro até JDBC e Ring por helper. Não há proibição genérica de estado: as regras cobrem símbolos e caminhos enumerados.

## Limites

- Não é prova dinâmica: não demonstra que as suítes passam, nem que a unidade roda sem rede ou banco. Isso exige executá-las nessas condições.
- Não enxerga `ns-resolve`, `requiring-resolve`, `eval`, reflexão, funções passadas como argumento de fora do projeto, nem caminhos montados por concatenação ou lidos do ambiente.
- A detecção de adaptadores é uma lista explícita; uma biblioteca nova de I/O precisa ser acrescentada.
- Interop de instância sem classe explícita no código (`(.getConnection ds)`) não é identificado.
- O `Dockerfile`, os scripts shell e o E2E não são analisados.
