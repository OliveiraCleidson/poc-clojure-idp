# Introspecção interna de access token

A V024 e `poc-idp.oauth.introspection/introspect!` decidem, dentro do IdP, se um access token continua valendo para uma API (OAuth-15).

**Não há rota HTTP de introspecção, e a [descoberta](oauth-descoberta.md) não a anuncia.** Nenhuma API externa consegue consultar o IdP online, e nada em `src/` chama `introspect!`.

Quem valida o token offline, pela assinatura e pelo JWKS, não enxerga uma revogação, um acesso ou escopo retirado, uma saída nem uma suspensão. Ele segue aceitando o token enquanto as conferências locais dele o tiverem por elegível, ele ainda confiar na chave que assinou, inclusive por um JWKS em cache, e o `exp` não tiver passado, contada a tolerância de relógio que ele aplicar. A verificação interna não reduz esse resíduo.

Este guia descreve o contrato para um futuro chamador. Ele não relata execução, teste nem operação.

## Chamada

```clojure
(introspection/introspect! ds signing-keys public-origin realm-id
                           {:resource-id resource-id :secret-hash secret-hash :token token})
```

| Argumento | O que é |
| --- | --- |
| `ds` | `DataSource` do runtime. `Connection`, embrulho do next.jdbc ou conexão fora de autocommit respondem `:unavailable` |
| `signing-keys` | o retorno de `signing/load-keys`, ou `nil`; só a parte pública é usada |
| `public-origin` | o texto de `IDP_PUBLIC_ORIGIN`, uma [origem HTTPS](oauth-assinatura.md) |
| `realm-id` | UUID do realm |
| `resource-id` | UUID da instância da API, a mesma da [credencial](oauth-introspeccao-credenciais.md) |
| `secret-hash` | os 32 bytes do SHA-256 do texto do segredo da credencial |
| `token` | o texto apresentado |

**O limite de tamanho é do chamador.** Nem `introspect!` nem o verificador limitam o `token`, e a emissão não garante um teto, porque audiência e escopos longos alongam o token. Quem receber conteúdo externo precisa impor o próprio limite antes de chamar. Também não há limite de taxa.

## Respostas

A resposta é sempre só `{:status s}`, sem claims, titular, cliente, escopos nem motivo.

| `:status` | Quando |
| --- | --- |
| `:active` | credencial reconhecida nas duas leituras, token verificado, emissão persistida ainda elegível e dentro do prazo |
| `:inactive` | credencial confirmada e chaves disponíveis, mas qualquer outro token: forma, assinatura, `kid`, emissor ou audiência que não conferem, ID token, refresh token, prazo vencido ou concessão que não vale mais |
| `:invalid-client` | `realm-id`, `resource-id` ou `secret-hash` fora do formato, sem ir ao banco; ou credencial não reconhecida: desconhecida, retirada, de outra instância ou realm, ou realm inativo |
| `:unavailable` | não há resposta confiável. Não é o mesmo que `:inactive`: nada foi decidido sobre o token |

`:invalid-client` vale mesmo sem chaves. A resposta `:unavailable` cobre os casos abaixo.

- Falta de emissor ou de um conjunto público íntegro do realm, ou falha do verificador.
- Falha do banco ou do pool, inclusive esquema sem a V024 ou `EXECUTE` não concedido.
- Conexão numa réplica.
- Conexão que poderia levar parâmetros ao log do servidor (`db/parameter-exposure`).
- `ds` inadequado ou resposta incoerente do banco.

`Exception` e `AssertionError` viram `:unavailable` sem registro em log. Outros `Error` não são capturados.

**Falta de chaves e `kid` desconhecido são casos diferentes**, ambos com a credencial reconhecida. Sem `signing-keys`, sem chave do realm, com um conjunto público que não é íntegro ou sem origem HTTPS, nada se sabe do token e a resposta é `:unavailable`. Com o conjunto do realm íntegro, um `kid` que não está nele responde `:inactive`.

## Verificação e reautenticação

1. Confere o formato dos argumentos da credencial.
2. **Primeira transação.** Confere que está no primário e sem log de parâmetros, e chama `idp_api.authenticate_oauth_resource`, que devolve a audiência literal da instância ou nada. Confirma e devolve a conexão.
3. **Sem conexão presa.** Verifica o token só com as chaves locais (RS256, `kid` conhecido, `typ` `at+jwt`) e exige as claims exatamente como a emissão as escreve, com a audiência da instância autenticada.
4. **Segunda transação, `REPEATABLE READ READ ONLY`.** A função `idp_api.introspect_oauth_access` autentica a credencial de novo e relê a emissão e a elegibilidade. Ela roda também para token recusado.
5. Compara os fatos persistidos com as claims e aplica o prazo.

Uma credencial retirada entre as duas transações é recusada na segunda.

## Relógio, retrato e commit

- **Relógio.** A hora é o `clock_timestamp()` do primário, lido na função de decisão. O token vale quando `iat <= hora < exp`, em segundos inteiros. A emissão dá 300 segundos.
- **Retrato único.** As leituras decisivas enxergam um só estado do primário. A primeira leitura da segunda transação, inclusive a da guarda que confere primário, isolamento e log de parâmetros, pode fixar esse retrato. Réplica não responde, porque o adaptador e as duas funções a recusam.
- **O que é visto.** Uma retirada ou revogação com commit confirmado até a fixação do retrato decisivo é vista.
- **Sobreposição.** Uma mudança ainda sem commit, ou confirmada depois de fixado o retrato, pode não aparecer. A chamada ainda pode responder `:active` mesmo que quem mudou já tenha recebido a confirmação. Uma chamada nova enxerga a mudança confirmada.
- **Esperas.** A consulta não pede a trava consultiva do realm. Ela ainda pode esperar por um lock de tabela ou por uma conexão do pool, e essa espera pode terminar em `:unavailable`. Os prazos são os do `DataSource` recebido, e o adaptador não define nenhum.
- `:active` descreve o retrato decisivo e a hora da decisão. O que o chamador fizer depois está fora dessa garantia.

## Sem toque

A consulta não grava nada, porque as duas funções só leem. Ela não renova a sessão, não consome código nem refresh token, não marca uso da credencial, não grava auditoria, e o adaptador não registra log.

## Escopo da API

A credencial é de **uma instância** (uma API num ambiente). `:active` só sai para um access token, emitido por código ou por giro, cuja concessão é daquela instância e cujo `aud` é a audiência dela. A credencial de um ambiente usada com o `resource-id` de outro responde `:invalid-client`. Um token de outra API responde `:inactive`.

`introspect!` não decide autorização. A API continua responsável por conferir o que o `scope` do token permite.

## Condições de invalidação

| Condição | Resposta | Volta a valer? |
| --- | --- | --- |
| credencial de introspecção retirada | `:invalid-client` | não |
| realm inativo | `:invalid-client` | a credencial volta ao reativar. Os tokens seguem `:inactive` se o realm foi desativado pela CLI, que apaga as sessões |
| sessão que aprovou encerrada ou vencida: saída, saída de todas, troca ou recuperação de senha, suspensão da conta, desativação do realm, inatividade ou prazo absoluto | `:inactive` | não |
| titular inativo | `:inactive` | a suspensão pelo produto apaga as sessões: não |
| revogação pelo titular, repetição válida do código ou reuso de refresh | `:inactive` | não |
| acesso da conta à aplicação revogado | `:inactive` | não, mesmo concedendo de novo |
| escopo consentido retirado numa versão posterior | `:inactive` | não, mesmo repondo |
| cliente confidencial suspenso (`suspended_at`) | `:inactive` | sim, ao liberar, se o restante continuar valendo |
| chave que assinou fora do conjunto local, com o realm ainda tendo chaves, ou outro emissor | `:inactive` | ao restaurar a chave ou a origem, dentro do prazo |

Um access token já emitido não é invalidado por um novo giro, por desligar a [política de renovação](oauth-renovacao.md), por retirar credencial de cliente nem por encerrar outra sessão do titular.

## Execução e gestão

A V024 não concede nada ao runtime. O `EXECUTE` nas duas funções vem da [matriz](../test/fixtures/grants.sql), depois do `migrate`, e, entre os logins do serviço, só o configurado para o runtime pode tê-lo. As guardas recusam que ele chegue a outro login ou aos papéis de operador, administração, envio e recuperação. Superusuário e migrador são a manutenção confiável, fora dessa regra. A matriz nomeia `idp_runtime` literalmente. Com outro login, adapte o destinatário das concessões, como no [login alternativo](convite.md). Esse login também precisa estar sem log de parâmetros, o que o [bootstrap](../test/fixtures/api-bootstrap.sql) configura.

A tabela abaixo separa a gestão da consulta.

| Papel | Credencial | Funções de consulta |
| --- | --- | --- |
| operador | cria e retira pelas funções e lê o cadastro, nunca o verificador | não executa |
| runtime | não lê a tabela nem gere | executa as duas, depois da matriz |

A consulta lê o verificador dentro das funções, com os direitos de `idp_api_owner`. O dono da tabela e o superusuário também o alcançam.

## Avanço

A V024 não cria tabela. Ela concede ao dono da API a leitura de três colunas e cria as duas funções. Aplique os três passos abaixo, da mesma revisão e na ordem em que aparecem.

1. O bootstrap ([api-bootstrap.sql](../test/fixtures/api-bootstrap.sql), como DBA).
2. O `migrate` (como `idp_migrator`, em `READ COMMITTED`).
3. A matriz ([grants.sql](../test/fixtures/grants.sql)).

Na primeira instalação, até a matriz, `introspect!` responde `:unavailable` a uma credencial de formato válido.

## Recuo só da aplicação

Não há downgrade de esquema. O recuo tira o código da aplicação e **mantém o esquema e as guardas atuais**, ou seja, o SQL da V024, a V024 em `migrations.clj`, a fronteira da V006, `api-bootstrap.sql` e `grants.sql`. Como não há rota nem chamador, nenhuma resposta HTTP muda. O runtime continua com o `EXECUTE` que a matriz deu.

1. Retire `poc-idp.oauth.introspection` e `poc-idp.oauth.introspection-token`.
2. Ajuste, na mesma revisão, o que os chama. São os testes unitários `oauth-introspection-unit-test` e `oauth-introspection-token-unit-test`, os integrados `oauth-introspection-test` e `oauth-introspection-concurrency-test`, além dos registros deles em `unit_runner` e `test_runner`. Há neles provas das funções SQL e das guardas. Preserve-as, sem esvaziar namespace para a suíte passar. O `delegation-test` e o `protection-test` ficam.
3. Revalide antes de publicar.

   ```sh
   bash scripts/aptidao.sh
   clojure -M:test
   clojure -M:test-integration
   ```

4. Não rode `migrate`, bootstrap ou matriz de uma revisão anterior à V024. As guardas antigas recusam funções e concessões que não conhecem.

## Onde conferir

| Assunto | Arquivo |
| --- | --- |
| contrato e transações | `src/poc_idp/oauth/introspection.clj` |
| verificação local e prazo | `src/poc_idp/oauth/introspection_token.clj` |
| autenticação e decisão | `resources/migrations/V024__oauth_access_introspection.sql` |
| elegibilidade | `oauth_grant_eligible` (V018) e `oauth_scope_mark` (V020) |
| comportamento coberto por testes | `test/poc_idp/oauth_introspection_test.clj` e `oauth_introspection_concurrency_test.clj` |
