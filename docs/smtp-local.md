# Transporte SMTP local

Módulo comum de envio para EMAIL-01/02/03 (`src/poc_idp/smtp.clj`), provado contra um coletor sintético em memória. Entrega só a `127.0.0.1`, sem TLS, autenticação, relay, fallback, redirecionamento ou proxy. Não envia e-mail real. O módulo não tem convites, códigos, modelos, fila, reserva ou reenvio; a [entrega do convite](convite.md#entrega-por-e-mail-v013) faz isso por fora dele.

## Contrato

```clojure
(require '[poc-idp.smtp :as smtp])

(def settings (smtp/config {:port 2525 :from "idp@example.test"}))

(smtp/send! settings {:to "pessoa@example.test"
                      :subject "Assunto sem dado sensível"
                      :body "Texto simples em UTF-8."
                      :delivery-id (java.util.UUID/fromString "00000000-0000-4000-8000-000000000001")})
;; => {:status :accepted}
```

`config` valida e completa a configuração local, sem abrir conexão. `send!` a valida de novo, faz uma única tentativa e bloqueia até o resultado. O caso de uso de entrega o chama fora de transação.

| Configuração | Regra | Padrão |
| --- | --- | --- |
| `:port` | inteiro de 1 a 65535, porta do coletor local | obrigatório |
| `:from` | remetente comum, endereço sintético | obrigatório |
| `:connect-timeout-ms` | 1 a 60000 | 2000 |
| `:read-timeout-ms` | 1 a 60000 | 5000 |
| `:write-timeout-ms` | 1 a 60000 | 5000 |

O host não é configurável. Chave desconhecida, como `:host` ou `:password`, é recusada. Configuração inválida lança `ex-info` com `{:code :smtp-config :field <chave>}`, sem valores: é erro de instalação, não resultado de entrega.

| Mensagem | Regra |
| --- | --- |
| `:to` | um endereço ASCII (`A-Z a-z 0-9 _ + - .` na parte local), sem lista, nome de exibição, aspas ou comentário, até 254 caracteres |
| `:subject` | não vazio, até 200 caracteres, sem controles ou quebras de linha, sem `@` nem `://` |
| `:body` | texto não vazio, até 65536 caracteres, sem `NUL` |
| `:delivery-id` | `java.util.UUID` da entrega, o mesmo em todo reenvio |

Endereços, do destinatário e do remetente, só em `.test`, `.example`, `.invalid`, `example.com`, `example.net` e `example.org` (com subdomínios). Outra chave na mensagem, como `:bcc`, é recusada.

O `Message-ID` é `<delivery-id@domínio-do-remetente>`. A estabilidade depende de o caso de uso guardar o `:delivery-id` e de não trocar o domínio do remetente entre reenvios. O coletor não elimina duplicatas e um servidor real também não precisa eliminá-las.

## Resultado

| `:status` | Significado | O que o chamador sabe |
| --- | --- | --- |
| `:accepted` | resposta `250` ao fim do conteúdo | o coletor aceitou; não é prova de entrega à caixa |
| `:temporary` | resposta `4xx`, ou falha de preparo ou de rede antes de o conteúdo começar | nada foi aceito; pode tentar depois, com limite de tentativas no chamador |
| `:permanent` | resposta `5xx`, ou mensagem inválida | repetir o mesmo pedido não ajuda |
| `:uncertain` | o conteúdo começou a ser transmitido e não houve `4xx`/`5xx` | pode ou não ter sido aceito; reenviar pode duplicar |

Os demais campos são seguros para registro: `:stage` (`:validation`, `:prepare`, `:connect`, `:envelope` ou `:data`), `:code` (inteiro `4xx`/`5xx` ou `nil`) e, na validação, `:field`. O texto do servidor, endereços, assunto e corpo nunca voltam no resultado.

## Registro do protocolo

O transporte não escreve log. O Angus Mail registraria envelope, conteúdo e respostas em dois loggers JUL, `org.eclipse.angus.mail.smtp` e `org.eclipse.angus.mail.smtp.protocol`. A cada envio, antes de criar a sessão, `send!` põe **os dois** em `OFF`, o que vale sobre nível explícito configurado antes. O logger raiz e os demais pacotes não são alterados.

- O efeito é do processo inteiro e não é desfeito: outro código da mesma JVM que use SMTP do Angus também fica sem esses registros.
- A defesa vale no início de cada chamada. Reconfigurar o JUL **durante** um envio não é coberto e pode reativar o registro naquela chamada.
- `org.eclipse.angus.mail.util.socket` continua como configurado. Em nível fino registra host, porta e prazos, sem dados da mensagem.
- Agente, proxy de rede ou captura de pacotes fora do JUL não são cobertos.

## Executar

Java 21 e Clojure CLI. A dependência é `org.eclipse.angus/angus-mail 2.0.5` em `deps.edn`.

```sh
clojure -M:test-smtp-unit   # validação, sem rede
clojure -M:test-smtp        # coletor efêmero em 127.0.0.1
```

Os dois ficam fora de `clojure -M:test` e de `clojure -M:test-integration`, e não usam banco, Docker ou servidor existente. O coletor (`test/poc_idp/smtp_collector.clj`) escolhe uma porta livre, guarda tudo em memória e é encerrado ao fim de cada teste. Ele não serve como coletor permanente.

## Limites

- Os prazos são por operação (conectar, cada leitura, cada escrita), não por chamada: um servidor que responda aos poucos soma mais que um limite, e não há prazo total.
- O tempo de conexão está configurado, mas não é exercitado: em loopback a conexão é aceita ou recusada na hora.
- O tempo de escrita é exercitado com bloqueio simulado no socket do teste. No macOS desta prova o loopback absorveu 300 000 bytes sem leitor, mais que a maior mensagem aceita: ali quem limita a espera por um coletor parado é o tempo de leitura.
- O chamador deve usar um assunto fixo por tipo de mensagem, sem código, token, nome ou outro dado da entrega. `@` e `://` são a única barreira automática: um código escrito ali passa.
- O corpo pode levar o que o caso de uso precisar, inclusive link com token. Ele trafega sem TLS dentro da própria máquina, e qualquer processo local que ocupe a porta configurada o recebe.
- Um resultado diferente de `250` ao fim do conteúdo que não seja `4xx` nem `5xx` é `:uncertain`.
- Envio real (TLS, autenticação, provedor, DNS, reputação) não faz parte deste módulo.
