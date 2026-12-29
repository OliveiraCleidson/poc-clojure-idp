# Cliente público e URI de redirecionamento (APP-03, APP-05, recorte TEN-06)

O operador cadastra, em uma aplicação existente, um cliente público de navegador com uma URI de redirecionamento, e o consulta. Usa as mesmas variáveis e a mesma role `idp_operator` dos comandos [`app`](app01-aplicacoes.md). Ainda não há OAuth: nada autentica, emite, redireciona nem acessa a URI.

```sh
clojure -M -m poc-idp.cli migrate   # variáveis de migration; aplica a V008
clojure -M -m poc-idp.cli client create '<realm-uuid>' '<app-uuid>' 'https://app.example.test/callback'
clojure -M -m poc-idp.cli client get '<realm-uuid>' '<app-uuid>' '<client-uuid>'
```

`data` traz `id`, `realm_id`, `application_id`, `redirect_uri` e `created_at`; no cadastro, também `correlation`, a gravada na auditoria. Não há segredo.

## Regras

- O realm precisa estar ativo para cadastrar e consultar. A aplicação precisa ser dele.
- O `id` é gerado no cadastro e não muda. Repetir o `create` cadastra outro cliente; cada um tem uma URI. Não há comando para alterar ou remover.
- O cliente não dá acesso, sessão nem privilégio a ninguém.

## URI aceita

A URI é gravada e devolvida como foi escrita, inclusive query, porta, maiúsculas e percent-encoding, para a comparação exata de uma etapa futura ([RFC 6749 §3.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2), [RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1)). Passe-a entre aspas no shell.

É aceita somente URI `https` absoluta, com host. São recusados: credenciais antes do host, fragmento (mesmo vazio), qualquer `*` literal (inclusive na query), espaço, controle e caractere fora do ASCII (use punycode e percent-encoding), porta fora de 1 a 65535 e sintaxe que o `java.net.URI` não aceite, como `_` no host. Não há exceção para `http` em loopback. Não coloque segredo na URI: ela aparece na saída da CLI.

| Recusa | `error.code` | Saída |
| --- | --- | --- |
| URI fora das regras (o texto não é ecoado) | `invalid_redirect_uri` | 3 |
| login sem `idp_operator` | `operator_required` | 4 |
| realm desativado ou ausente | `realm_unavailable` | 4 |
| aplicação ou cliente ausente, de outra aplicação ou de outro realm | `not_found` | 4 |

## Banco

A V008 cria `application_clients` e `application_client_registrations` (ator SQL, papel de conexão, correlação e horário). A FK composta prende o cliente à aplicação do mesmo realm (`application_clients_application_fk`), e uma FK adiada recusa no commit o cliente sem auditoria (`application_clients_registration_fk`). `idp_operator` lê `application_clients` e insere só as colunas do cadastro. Runtime não recebe nada. A auditoria não tem comando de consulta.

**Limite.** Só a CLI confere, sob a trava do realm, que o realm está ativo, e valida a sintaxe completa da URI. Quem tem `idp_operator` e faz `INSERT` direto nas duas tabelas pode cadastrar em realm desativado. O banco garante o escopo, a auditoria e um piso para a URI (`application_clients_redirect_uri_check`: HTTPS, ASCII visível, sem `@` na autoridade, `#` ou `*`), que não substitui o validador.

## Implantação e reversão

Aplique a V008 antes de usar os comandos; sem ela eles respondem `database_schema_error`. Para reverter, volte o código: as duas tabelas ficam sem uso e não afetam a versão anterior.
