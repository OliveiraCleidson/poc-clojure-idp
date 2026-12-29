# Verificações de arquitetura

Análise estática com o clj-kondo do alias `:lint` e o reader do Clojure. Não inicia servidor, banco, contêiner nem navegador.

## Comandos

```sh
bash scripts/aptidao.sh                      # projeto atual
bash scripts/aptidao.sh --metrics            # tabela TSV por namespace de src
bash scripts/aptidao.sh --self-test          # exemplos sintéticos, com desfecho esperado para cada um
bash scripts/aptidao.sh --fixture <nome>     # um exemplo, com o código de saída real
bash scripts/aptidao.sh --only-src <raiz>    # só fontes de src
bash scripts/aptidao.sh --contracts <referencia.smithy> <nome>  # contrato Smithy offline
```

Saída: `0` aprovado, `1` violação, `2` análise impossível (sintaxe inválida, fonte ausente, uso incorreto). Uma falha ao carregar o próprio verificador sai com `1`.

`--only-src` não avalia os contratos por símbolo, os aliases de `deps.edn`, o classpath das suítes nem o registro dos testes.


## Verificação do contrato Smithy

O comando focal valida o modelo local, compara duas gerações e compila e importa o pacote de consumo. Ele não inicia o IdP nem testa o servidor. Use um arquivo Smithy anterior, preservado fora do checkout, como referência independente. Por exemplo, guarde a versão aprovada de `contracts/list-realm-users.smithy` em um diretório protegido contra alterações antes de editar o modelo atual. Não use a própria candidata como referência. O SHA-256 do modelo usado pelos autocontroles desta versão é `6529fb448311d6de04d4eec23117c143c6996e07234cea5a633b54a74f55b792`.

```sh
bash scripts/aptidao.sh --contracts <referencia.smithy> <nome>
```

O nome precisa ser único. O comando cria as saídas `aptidao-<nome>-g1`, `aptidao-<nome>-g2` e o consumidor `aptidao-<nome>-n1`. Para a prova HTTP separada, informe `IDP_SDK_RUN=aptidao-<nome>-n1`; siga [`contracts/prova-http/README.md`](../contracts/prova-http/README.md). A igualdade do JSON decodificado com a página da SDK protege a fidelidade da resposta nesta revisão. Uma diferença detectada, sozinha, não demonstra quebra para clientes anteriores.

Requisitos locais: JDK 21, Maven 3.10.0, Node 24.22.0 e npm 11.19.1, com `JAVA_HOME`, `MAVEN_HOME` e `NODE_HOME` apontando para essas instalações. Os caches privados precisam existir em `.local/generated/smithy/m2/` e `.local/generated/npm/cache/`. Para prepará-los, use os comandos existentes `bash contracts/tooling/gerar.sh resolve <nome>` e `bash contracts/tooling/pacote.sh baixar <nome>` em ambiente autorizado. Depois disso, `--contracts` usa `gerar.sh resolve-offline`, confere os 22 JARs com `contracts/tooling/jars.sha256` e não resolve dependências pela rede. O comando também exige saídas ainda não usadas e grava somente sob `.local/generated/`. Com os caches prontos, execute em ambiente limpo, com diretórios de usuário e temporários privados e rede bloqueada.

A comparação de evolução recebe os modelos Smithy puros. `validate` e `build` incluem o protocolo `contracts/tooling/protocolo-restjson1.smithy` para gerar OpenAPI. As verificações conferem serviço, operação, vínculos, campos, tipos, erros e correlação. A aptidão cruza cada operação do serviço com o caminho e o método projetados. Em gestão exige realm e aplicação, correlação nas respostas modeladas e chave de idempotência nas escritas. O consumidor é empacotado e importado em diretório isolado. O tipo TypeScript para `int64` é `number`, sem precisão exata garantida para todos os valores possíveis.

Os autocontroles sintéticos têm execução separada e usam a mesma referência independente:

```sh
bash contracts/tooling/aptidao-controles.sh <referencia.smithy> <nome>
```

Eles precisam também de Python 3 e `tar`. Criam cópias privadas e verificam mudanças compatíveis, remoção da operação, entrada obrigatória, diferenças de bytes, referência inválida e ferramenta ausente. Os resultados ficam sob `.local/generated/smithy/controles-<nome>/`. Essa verificação offline não testa o servidor.

A prova HTTP da SDK é distinta e está descrita em [`contracts/prova-http/README.md`](../contracts/prova-http/README.md). Ela usa o consumidor produzido por `--contracts` e exercita o Ring/Jetty e o banco descartável segundo seus próprios pré-requisitos.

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
| `ciclo` | namespaces de `src` e `test` se requerem em ciclo |
| `namespace-sem-require` | um fonte de `src` usa um símbolo qualificado sem o `require` correspondente |
| `entrada-jdbc` | HTTP ou CLI dependem diretamente de JDBC ou usam as classes de acesso ao banco verificadas |
| `entrada-sql` | HTTP ou CLI contêm um comando SQL literal reconhecido |
| `dependencia-invertida` | um módulo interno de `src` importa HTTP ou CLI |
| `routes-unreachable` | `server/handler` deixa de usar `server.routes`, direta ou indiretamente por auxiliar do próprio `poc-idp.server` |
| `routes-nao-neutro` | `server.routes` depende de outro módulo do produto ou de um adaptador, ou usa I/O de `clojure.core` |
| `endpoint-dependency` | um `server.*-endpoint` depende de outro, direta ou indiretamente |
| `endpoint-reaches-jetty` | um endpoint alcança `server.jetty` |
| `jetty-outside-adapter` | Jetty ou servlet aparecem em `src` fora de `server.jetty` |
| `ciclo-de-vida-do-jetty` | `src` cita `serve`, `stop!` ou `join!` de `server.jetty` fora das chamadas em `server/start!`, `stop!` e `join!` |
| `regra-pura-alcanca-adaptador` | uma função da lista alcança, direta ou transitivamente, JDBC, Ring, I/O, `System`, processo, socket, Argon2 ou impressão |
| `regra-pura-ausente` | uma função da lista deixa de existir |
| `simbolo-permitido-ausente` | um caminho contratado de HTTP, CLI, inicialização ou decisão OAuth deixa de alcançar a operação |
| `simbolo-proibido-alcancado` | um caminho por símbolo cruza uma fronteira proibida, ou o servidor cita uma operação administrativa |
| `operacao-administrativa-como-valor` | `src` passa uma operação administrativa como valor em vez de chamá-la |
| `operacao-administrativa-injetada` | uma chamada de fora para o servidor recebe, escrita nos argumentos, uma operação administrativa ou uma var que a alcança |
| `registro-de-testes` | um namespace com `deftest` não está em exatamente uma lista, ou uma lista cita um namespace sem teste ou sem `require` |
| `entrada-cruzada` | a unidade carrega a suíte SQL ou a fixture de navegador, ou a SQL carrega a fixture |
| `entrada-dependencia` | há biblioteca de navegador no classpath de uma suíte, ou Testcontainers no da unidade |
| `entrada-e2e` | o classpath ou uma string dos namespaces carregados aponta para `e2e/` |
| `unidade-usa-banco` | um namespace de teste carregado pela unidade usa `DriverManager` ou Testcontainers |
| `entrada-ausente`, `produto-inclui-testes` | o alias perde o namespace principal, ou `test` entra em `:paths` |

### Tamanho dos arquivos

O comando padrão informa o caminho, a contagem e o limite de cada arquivo que exceder 1.000 linhas. Com `--only-src`, a regra se restringe a `src`. Uma quebra CRLF conta como uma quebra e a última linha conta mesmo sem quebra final. Ao dividir um arquivo, agrupe funções ou testes por responsabilidade.

### Fronteira entre entradas e persistência

As regras valem para `poc-idp.server`, `poc-idp.cli` e seus subnamespaces. A entrada interpreta o pedido e traduz o resultado. O módulo de cada caso de uso controla a transação. A CLI pode iniciar o servidor e ambas as entradas podem chamar funções que usam JDBC internamente.

Por exemplo, HTTP e CLI compartilham `realms/find-by-id`. O servidor converte o resultado de `db/ready?` em 200 ou 503. A CLI chama `db/require-operator!` antes de executar os comandos protegidos. Capturar `SQLException` para traduzir erros continua permitido.

A verificação usa os símbolos resolvidos pelo clj-kondo e também lê strings Clojure, ignorando comentários. O teste de SQL é uma heurística pelo início da string, como `SELECT` ou `INSERT INTO`. Pode sinalizar texto comum com esse início e deixar passar SQL montado em tempo de execução.

### Composição do servidor

`server/handler` compõe as rotas. O uso de `server.routes` precisa partir dele ou de um auxiliar em `poc-idp.server`: o `require` sozinho e o uso feito pelo Jetty ou por um endpoint não contam. `server.routes` só reconhece método e URI: não depende de outro módulo do produto e não usa `slurp`, `spit`, `println`, `prn`, `print` nem `read-line`. Cada `server.*-endpoint` atende um assunto; o que dois deles compartilham fica em um módulo que não seja endpoint. Só `server.jetty` conhece Jetty e servlet, e nenhum endpoint depende dele. O ciclo de vida do servidor é controlado por `server/start!`, `stop!` e `join!`: só eles chamam `serve`, `stop!` e `join!` do adaptador, e o handler não os alcança.

A regra de endpoint vale pelo nome do namespace: um endpoint sem o sufixo `-endpoint` não é vigiado.

### Operações administrativas

A lista `cli-admin-required`, em `test/architecture/aptidao.clj`, é única e vale nos dois sentidos:

- `cli/execute` precisa alcançar cada operação dela. Renomear ou remover uma chamada reprova, em vez de esvaziar a regra em silêncio.
- `server/handler` não pode alcançar nenhuma, direta ou indiretamente.
- `poc-idp.server` e seus subnamespaces não podem sequer citá-las. Isso cobre `defmethod`, `defrecord`, `extend-protocol` e formas de topo, que não aparecem no grafo de chamadas.
- Nenhum fonte de `src` pode passá-las como valor, o que impede entregá-las ao HTTP por parâmetro, mapa de dependências ou `partial`. A chamada direta continua livre.
- Uma chamada de um módulo de fora para o servidor não pode trazer, nos argumentos, uma função que chame uma delas, uma var do produto que as alcance (inclusive dentro de um mapa nomeado) nem a própria chamada administrativa. Usar um wrapper na própria CLI, por exemplo num mapa de comandos, continua permitido.

Uma operação administrativa nova precisa entrar na lista para ser vigiada.

A administração delegada não está na lista: o HTTP chama `delegated-write!`, `delegated-get` e `delegated-list`, que revalidam sessão e mandato. O handler também não pode alcançar `server/start!`, `server/stop!`, `server/join!`, `server.jetty/serve`, `stop!`, `join!`, `cli/execute` nem `cli/-main`.

### Outros contratos por símbolo

- `server/handler` alcança `authenticate!`, `delegated-get`, `delegated-list`, `delegated-write!` e `lock-realm!`.
- `cli/-main` alcança `server/start!`, `stop!` e `join!`, as funções `serve`, `stop!` e `join!` de `server.jetty` e a escrita delegada.
- `introspect!` e `userinfo!` alcançam `verify-token` e `matches-issuance?`.

`matches-issuance?` está na lista de funções puras (`project-pure-rules`). Uma regra pura nova precisa entrar nela para ser vigiada.

### Registro dos testes

As três listas são separadas:

- unidade: os namespaces passados a `run-tests` no runner do alias `:test`;
- integral: o ramo padrão do `(case args ...)` no runner de `:test-integration`. Um foco por argumento não conta como registro;
- SMTP: o último argumento dos aliases `test-smtp*`.

Um namespace novo com `deftest` entra em uma delas. Unidade e integral também precisam do `require` no runner.

## Limites

- Não é prova dinâmica: não demonstra que as suítes passam, nem que a unidade roda sem rede ou banco. Isso exige executá-las nessas condições.
- Não enxerga `ns-resolve`, `requiring-resolve`, `eval`, reflexão nem caminhos montados por concatenação ou lidos do ambiente.
- O alcance por símbolo não segue funções recebidas como argumento. O wrapper administrativo só é visto quando está escrito dentro da própria chamada ao servidor: montado antes num `let`, passado por `apply`, `partial` sobre a função do servidor ou `->`, definido por `defmethod` ou registrado por efeito, ele não é detectado. Não há análise de fluxo de dados.
- A checagem dos argumentos também reprova uma chamada administrativa usada só para preparar um valor ali dentro; faça a preparação antes da chamada.
- A detecção de adaptadores é uma lista explícita; uma biblioteca nova de I/O precisa ser acrescentada.
- Interop de instância sem classe explícita no código (`(.getConnection ds)`, `(.stop server)`) não é identificado.
- O `Dockerfile`, os scripts shell e o E2E não são analisados.
