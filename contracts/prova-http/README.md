# Prova de consumo da SDK contra o IdP local

Chama `ListRealmUsers` com a SDK compilada contra o handler de produção no Jetty real, em `127.0.0.1` e porta efêmera, com PostgreSQL 17.6 descartável e contas sintéticas em dois realms. A [jornada das demos](../../demos/README.md) também usa a SDK. Ambas são opcionais.

## Condições do ensaio

- **Contêineres só no loopback.** Sem ajuste, o Testcontainers publica o PostgreSQL e o Ryuk em todas as interfaces. Rode a prova somente com o [modificador de laboratório](#modificador-de-loopback).
- Java 21, e Node 20 ou mais novo em `NODE_HOME` (pasta que contém `bin/node`).
- Docker local por socket Unix, com as imagens `postgres:17.6` e `testcontainers/ryuk:0.14.0` já presentes. Se faltarem, o Testcontainers as baixa.
- A SDK compilada e instalada num consumidor isolado, em `.local/generated/npm/<execução>/consumidor/`. O [comando único de aptidão](../../docs/aptidao-clojure.md#verificação-do-contrato-smithy) já deixa esse consumidor pronto.

## Modificador de loopback

Fica fora do projeto. Crie a pasta e os dois arquivos de configuração.

```sh
L="$(mktemp -d)/loopback"
mkdir -p "$L/src/janela" "$L/classes/META-INF/services"
printf '{:paths ["classes"]}\n' > "$L/deps.edn"
echo janela.SomenteLoopback > "$L/classes/META-INF/services/org.testcontainers.core.CreateContainerCmdModifier"
```

Salve a classe abaixo em `$L/src/janela/SomenteLoopback.java`.

```java
package janela;

import com.github.dockerjava.api.command.CreateContainerCmd;
import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.Ports;
import org.testcontainers.core.CreateContainerCmdModifier;

/** Publica toda porta exposta só em 127.0.0.1. Carregado por ServiceLoader, fora da árvore validada. */
public final class SomenteLoopback implements CreateContainerCmdModifier {
    @Override
    public CreateContainerCmd modify(CreateContainerCmd cmd) {
        Ports ports = new Ports();
        ExposedPort[] exposed = cmd.getExposedPorts();
        if (exposed != null) {
            for (ExposedPort port : exposed) {
                ports.bind(port, Ports.Binding.bindIp("127.0.0.1"));
            }
        }
        cmd.getHostConfig().withPortBindings(ports).withPublishAllPorts(false);
        return cmd;
    }
}
```

## Uso

Use o mesmo shell em que definiu `L`, na raiz do projeto. `IDP_SDK_RUN` escolhe o consumidor.

Se você já rodou `bash scripts/aptidao.sh --contracts <referencia.smithy> rodada1`, o consumidor `aptidao-rodada1-n1` está pronto. Use-o direto, sem compilar de novo num destino já ocupado. Com outro nome de rodada, troque `rodada1`.

```sh
javac -d "$L/classes" -cp "$(clojure -Spath -M:test-integration)" "$L/src/janela/SomenteLoopback.java" &&
  IDP_SDK_RUN=aptidao-rodada1-n1 JAVA_OPTS=-Djava.net.preferIPv4Stack=true \
    clojure -Sdeps "{:deps {janela/loopback {:local/root \"$L\"}}}" -M:test-integration --sdk-http-tests
```

### Alternativa manual

Sem o comando único, gere e compile com nomes ainda não usados, com `JAVA_HOME` e `NODE_HOME` definidos como no [guia de ferramentas](../tooling/README.md). Troque `r1` pelo nome de uma resolução já feita e `g2` e `n2` por nomes livres. O `&&` impede a prova quando a geração ou a compilação falha.

```sh
bash contracts/tooling/gerar.sh build r1 g2 &&
  bash contracts/tooling/pacote.sh compilar g2 n2 &&
  javac -d "$L/classes" -cp "$(clojure -Spath -M:test-integration)" "$L/src/janela/SomenteLoopback.java" &&
  IDP_SDK_RUN=n2 JAVA_OPTS=-Djava.net.preferIPv4Stack=true \
    clojure -Sdeps "{:deps {janela/loopback {:local/root \"$L\"}}}" -M:test-integration --sdk-http-tests
```

Enquanto a prova roda, confira em outro terminal que as duas imagens aparecem só com `127.0.0.1`. Se alguma aparecer em outro endereço, interrompa a prova.

```sh
docker ps --filter label=org.testcontainers=true --format '{{.Image}} {{.Ports}}'
```

Cada caso imprime uma linha com status, código, nome do erro, se a classe é tipada, onde a correlação apareceu e quantas idas houve. A última linha conta casos e chegadas. O comando sai com código diferente de zero em qualquer falha.

## O que confere

- No 200 de A e de B, em duas páginas, busca, página vazia e teto de `limit`, o corpo bruto do provedor é igual à saída da SDK, com os tipos e o conteúdo esperados.
- No 400, 401 e 403, status, `error.code` e `x-correlation-id` vêm da mesma resposta, no campo do erro ou em `$response`.
- Sessão ausente, sessão de A no realm B e mandato revogado são recusados.
- Há uma ida por caso, sem retry, e nenhuma ida quando o destino diverge ou o transporte falha antes do envio.
- `limit=0` precisa chegar ao servidor. A SDK não identifica recusa local, então a ausência de ida reprova.
- Todos os casos precisam rodar e, depois da última resposta, o processo Node precisa encerrar com código 0, no prazo e sem linha a mais.

## Limites

- A SDK é usada como gerada. A prova exige as classes InvalidRequest, Unauthenticated e Forbidden para os erros JSON 400, 401 e 403 exercitados.
- O cookie é injetado pelo transporte do cliente, depois de conferir protocolo, host, porta, método e rota do realm.
- Não cobre 404, 503, TLS, navegador nem outros clientes.
