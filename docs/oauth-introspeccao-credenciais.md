# Credenciais de introspecção pela CLI

**A consulta online é a [rota de introspecção](oauth-introspeccao.md#rota-http).** A API se autentica nela com estas credenciais, e a [descoberta](oauth-descoberta.md) anuncia a rota. Cadastrar uma credencial não muda o que as outras rotas aceitam. Um token já assinado continua válido para quem confere só a assinatura, até `exp`.

A credencial pertence a uma API em um ambiente, a instância `<recurso-uuid>` de [`resource create`](recursos-e-escopos.md). Não vale para outra API, nem para a mesma API em outro ambiente. Não é credencial de cliente: não autentica no `POST /token`, e o segredo de um [cliente confidencial](oauth-credenciais-cli.md) não serve no lugar dela.

Os comandos usam as variáveis e a role `idp_operator` dos demais comandos do operador e exigem a V023 aplicada. O runtime não lê a tabela nem executa as funções de gestão. Das funções desta credencial, com a V024 e a matriz ele executa só as duas [de consulta](oauth-introspeccao.md#execução-e-gestão).

```sh
clojure -M -m poc-idp.cli resource add-introspection-credential '<realm-uuid>' '<recurso-uuid>' "$HOME/idp-segredos/api-1"
clojure -M -m poc-idp.cli resource list-introspection-credentials '<realm-uuid>' '<recurso-uuid>'
clojure -M -m poc-idp.cli resource retire-introspection-credential '<realm-uuid>' '<recurso-uuid>' '<credencial-uuid>'
```

| Comando | Realm inativo | `data` |
| --- | --- | --- |
| `add-introspection-credential` | recusa, sem criar arquivo | metadados da credencial e `secret_file` |
| `list-introspection-credentials` | aceita | `credentials`, `count`, `realm_id` e `resource_id` |
| `retire-introspection-credential` | aceita | metadados e `changed` |

Os metadados são `id`, `realm_id`, `resource_id`, `slot`, `actor_role`, `connection_role`, `correlation`, `created_at`, `retired_at`, `retired_actor_role`, `retired_connection_role` e `retire_correlation`. Nenhum comando lê nem mostra o segredo ou o verificador. Na retirada, `correlation` é a da retirada.

## Emissão

O login do operador precisa estar sem log de parâmetros, e o arquivo precisa ser novo, num diretório só seu. São as mesmas regras da credencial de cliente: veja [antes de emitir](oauth-credenciais-cli.md#antes-de-emitir). Sem elas, o comando responde `unsafe_database_logging` ou `secret_destination_error` sem criar nada.

O segredo tem 43 caracteres base64url, fica só no arquivo, sem quebra de linha, com modo 0600. O banco recebe apenas o SHA-256. Não há como lê-lo de novo: se o arquivo se perder, emita outro e retire o antigo. A CLI nunca sobrescreve nem apaga arquivo.

A V023 não aceita o mesmo verificador duas vezes em toda a tabela de credenciais de introspecção, mesmo em outra instância, de qualquer realm, e mesmo depois da retirada. A garantia é só dessa tabela: não há comparação com os verificadores de credencial de cliente nem com os de outra tabela. Quem confere a credencial é a [verificação interna](oauth-introspeccao.md), que exige também realm ativo e credencial não retirada.

## Giro

Há no máximo duas credenciais vigentes por API e ambiente.

1. `add-introspection-credential` com um caminho novo. A anterior continua vigente.
2. Entregue o arquivo a quem opera a API, por um canal seu.
3. `list-introspection-credentials` para achar a antiga e `retire-introspection-credential` com o ID dela.

Nem a rota nem a verificação interna registram qual credencial foi usada. Por isso o IdP não confirma que a API passou a usar o segredo novo.

A retirada é definitiva: não há reativação, nem reativando o realm. Repeti-la responde `changed: false` e mantém o ator, a correlação e o horário da primeira. Depois do commit, nenhuma nova chamada da verificação interna aceita a credencial. Uma chamada que já estava em curso segue o [limite da sobreposição](oauth-introspeccao.md#relógio-retrato-e-commit).

## Quando não há confirmação

`add-introspection-credential` e `retire-introspection-credential` podem terminar em `commit_unknown`: o servidor pode ter gravado e a resposta ter se perdido. A mensagem traz o ID. A CLI não repete a operação. Não repita nem descarte o arquivo antes de conciliar.

`list-introspection-credentials` espera a trava do realm: quando responde, a lista já inclui o desfecho da operação que estava em curso. A CLI não define prazo para essa espera, e sem um prazo configurado no banco o comando pode continuar aguardando. Se a consulta falhar ou for interrompida, ela não confirma o resultado da operação anterior. Restabeleça o acesso ao banco e repita apenas a consulta, não a emissão nem a retirada.

- Emissão: o ID na lista confirma o registro. O segredo só vale se, além disso, `retired_at` estiver vazio. Sem o ID, descarte o arquivo.
- Retirada: com `retired_at` preenchido, ela vale. Vazio, repita `retire-introspection-credential`.

Se o processo morrer sem responder, o ID não foi informado. Guarde o `id` de cada emissão: na lista, um ID que não consta dos seus registros é candidato a órfão. Confirme com quem mais opera a API que ninguém o emitiu antes de retirá-lo.

## Recusas

| `error.code` | Saída | Situação |
| --- | --- | --- |
| `invalid_uuid` | 3 | argumento inválido |
| `secret_destination_error` | 3 | diretório ou caminho fora das regras |
| `secret_file_exists` | 4 | já há arquivo ou link no destino |
| `not_found` | 4 | API ou credencial fora do escopo informado |
| `credential_limit` | 4 | já há duas vigentes |
| `realm_unavailable` | 4 | realm inativo ou inexistente na emissão |
| `operator_required` | 4 | login sem `idp_operator` |
| `secret_delivery_error` | 5 | falha ao gravar; a credencial não foi criada |
| `unsafe_database_logging` | 5 | login do operador com log de parâmetros |
| `commit_unknown` | 5 | commit sem confirmação |
| `unconfirmed_record` | 5 | a releitura não bateu com o que foi gravado; nada foi alterado |
| `database_schema_error` | 5 | V023 não aplicada |

## Recuo só dos comandos

O recuo tira os três comandos e mantém no lugar o esquema atual (V023, V024 e V025), a matriz de privilégios e o migrador novos. Nada no banco muda.

1. Com os comandos ainda disponíveis, liste e retire as credenciais que não devem continuar vigentes. Depois do recuo não há comando para isso. A que ficar vigente continua sendo aceita pela [rota de introspecção](oauth-introspeccao.md#rota-http).
2. Prepare a revisão atual sem os comandos: saem as entradas deles em `cli.clj`, o namespace `poc-idp.introspection-credentials` e o teste unitário dele, com o registro no `unit_runner`. Ficam o SQL da V023, da V024 e da V025, as três em `migrations.clj`, a matriz ampliada na V006, em `api-bootstrap.sql` e em `grants.sql`, e o `delegation_test` com o inventário ampliado.
3. Ajuste o teste integrado `poc-idp.introspection-credential-test`, que também chama os comandos. O seletor `--oauth-introspection-credential-cli-tests` e a lista padrão do `test_runner` o executam: sem o ajuste, o executor cobra comandos que não existem mais. Mantenha o namespace e os registros dele, porque há provas de banco ali.
   - Ficam como estão `the-verifier-is-never-accepted-twice`, `concurrent-realms-cannot-both-register-the-same-verifier`, `the-functions-keep-the-v020-states-and-the-check-order`, `only-the-operator-reaches-the-metadata-and-the-management-functions` e `reapplies-populated-and-refuses-drift-and-undue-reach`.
   - Os testes `oauth-introspection-route-test` e `oauth-userinfo-route-test` também preparam a credencial por `poc-idp.introspection-credentials`. Troque essa preparação por chamadas às funções da V023 e mantenha os dois registrados. O `oauth-logout-route-test` reaproveita as duas preparações por var privada, e a troca o alcança.
   - O `oauth-userinfo-guard-test` chama os comandos pela CLI, inclusive num caso que precisa ser recusado pela guarda. Sem o comando ele recebe `usage_error` e falha: siga o [ajuste descrito](oauth-userinfo.md#introspecção-numa-árvore-com-userinfo), sem afrouxar o controle.
   - Tirar um seletor não tira o namespace da lista padrão nem do `require`. Não apague namespace ou var que outro teste use, porque o `test_runner` inteiro deixa de carregar. O [guia do UserInfo](oauth-userinfo.md#introspecção-numa-árvore-com-userinfo) lista o que mais depende da introspecção.
   - Nos demais saem os passos que dependem dos comandos (`add`, `list-of`, `retire` e `it/cli`). As asserções de banco ficam, como as de FK, lugares, retirada definitiva e escrita sem efeito. Quando precisarem de preparação, use `add!` e `retire!`, que chamam as funções da V023.
4. Revalide a suíte antes de publicar:

   ```sh
   bash scripts/aptidao.sh
   clojure -M:test
   clojure -M:test-integration --oauth-introspection-credential-cli-tests
   clojure -M:test-integration --oauth-userinfo-guard-tests
   clojure -M:test-integration --oauth-logout-route-tests
   clojure -M:test-integration
   ```

   Uma falha barra o recuo até a causa ser corrigida. Não pule nem esvazie teste, não afrouxe guarda e não tire o namespace dos registros para a suíte passar. Confira que o seletor ainda executa os casos que ficaram: um namespace esvaziado também passa.
5. Não volte a uma revisão sem a V024, ou sem a V025 num banco que já a tem, para rodar o bootstrap ou o `migrate`, e não reaplique a matriz antiga, porque a V006 anterior recusa função que não está na matriz dela.

O histórico fica: não apague tabela, funções nem linhas. Credenciais vigentes e retiradas, com ator, login, correlação e horários, permanecem, e os comandos voltam a listá-las se forem republicados.

## Limites

- A trava do realm fica tomada enquanto o arquivo é gravado, e os logins do realm esperam. Use disco local.
- O segredo passa por uma `String` da JVM, que não é apagada da memória.
- Quem tem `idp_operator` pode chamar as funções da V023 direto, sem as conferências da CLI.
- Os limites de conferência do diretório são os dos [comandos de cliente](oauth-credenciais-cli.md#limites).
