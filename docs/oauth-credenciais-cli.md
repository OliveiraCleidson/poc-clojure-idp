# Cliente confidencial e credenciais pela CLI

O operador cadastra um cliente confidencial e administra as credenciais dele. Usa as mesmas variáveis e a mesma role `idp_operator` de [`client create`](app03-clientes.md), que continua igual, assim como `client get`. Os comandos abaixo exigem a V020, descrita no [guia do banco](oauth-confidencial.md). Como o cliente apresenta o segredo ao servidor é contrato do endpoint de token, fora deste guia.

```sh
clojure -M -m poc-idp.cli client create-confidential '<realm-uuid>' '<app-uuid>' 'https://app.example.test/callback'
clojure -M -m poc-idp.cli client add-credential '<realm-uuid>' '<app-uuid>' '<client-uuid>' "$HOME/idp-segredos/portal-1"
clojure -M -m poc-idp.cli client list-credentials '<realm-uuid>' '<app-uuid>' '<client-uuid>'
clojure -M -m poc-idp.cli client retire-credential '<realm-uuid>' '<app-uuid>' '<client-uuid>' '<credencial-uuid>'
```

`create-confidential` responde os mesmos campos de `create`. O tipo não muda depois, e o cadastro não emite credencial.

| Comando | Realm inativo | `data` |
| --- | --- | --- |
| `create-confidential` | recusa | como `create` |
| `add-credential` | recusa, sem criar arquivo | metadados da credencial e `secret_file` |
| `list-credentials` | aceita | `credentials`, `count` e o trio |
| `retire-credential` | aceita | metadados e `changed` |

Os metadados são `id`, `realm_id`, `application_id`, `client_id`, `slot`, `actor_role`, `connection_role`, `correlation`, `created_at`, `retired_at`, `retired_actor_role`, `retired_connection_role` e `retire_correlation`. Nenhum comando lê nem mostra o verificador. Em `retire-credential`, `correlation` é a da retirada.

## Antes de emitir

O login do operador precisa estar sem log de parâmetros, senão `add-credential` responde `unsafe_database_logging` sem criar nada. Como superusuário, para cada login operador:

```sql
ALTER ROLE <login> IN DATABASE <banco> SET log_parameter_max_length = 0;
ALTER ROLE <login> IN DATABASE <banco> SET log_parameter_max_length_on_error = 0;
```

A conferência também recusa `debug_print_plan`, `auto_explain` ativo e `preferQueryMode=simple`.

Prepare um diretório seu, só seu:

```sh
mkdir -m 700 "$HOME/idp-segredos"
```

O destino precisa ser um arquivo que não existe. O diretório tem de:

- ser do usuário do processo, sem acesso de grupo ou outros e sem nenhuma ACL que conceda acesso a outra conta, nem a herdada só pelo arquivo;
- não ter link em nenhum trecho do caminho (no macOS, `/tmp` e `/var` são links: use `/private/...`);
- ter ancestrais que só você ou o root possam trocar: do seu usuário ou do root, sem escrita de grupo ou outros (salvo com o bit sticky) e sem ACL que conceda escrita, criação, remoção ou troca de permissão a outra conta.

Negações de ACL não contam, como a `everyone deny delete` do diretório pessoal no macOS. Se um ancestral estiver aberto, como uma pasta de projetos com modo `0777`, use um diretório fora dela.

## O segredo

São 32 bytes do `SecureRandom` em base64url sem padding: 43 caracteres. O arquivo tem só o segredo, sem quebra de linha, e nasce com modo 0600. O banco recebe apenas o SHA-256 do texto ASCII. O segredo não aparece na saída, em erro nem em argumento, e não há como lê-lo de novo: se o arquivo se perder, emita outro e retire o antigo.

A CLI grava o arquivo e o leva ao disco antes do commit. Ela nunca sobrescreve nem apaga: depois de uma recusa ou falha, remover um arquivo que sobrou é decisão sua.

## Giro

Há no máximo duas credenciais vigentes por cliente.

1. `add-credential` com um caminho novo. A anterior continua valendo.
2. Entregue o arquivo ao cliente por um canal seu e confirme que ele passou a usar o segredo novo.
3. `list-credentials` para achar a antiga e `retire-credential` com o ID dela.

A retirada é definitiva: não há reativação, nem reativando o realm. Repeti-la responde `changed: false` e mantém o ator, a correlação e o horário da primeira. Se um segredo vazou, retire a credencial; em realm inativo não é preciso reativá-lo.

## Quando não há confirmação

`create-confidential`, `add-credential` e `retire-credential` podem terminar em `commit_unknown`: o servidor pode ter gravado e a resposta ter se perdido. A mensagem traz o ID gerado. Não repita a operação nem descarte o arquivo antes de conciliar.

`list-credentials` espera a trava do realm, então a resposta já inclui o desfecho da operação que estava em curso. Se o banco ainda não largou a transação, o comando falha com `database_unavailable`: repita.

- Cadastro: rode `list-credentials` com o ID do cliente. Se responder, o cadastro foi gravado; com `not_found`, não foi.
- Emissão: o ID na lista confirma o registro. O segredo só vale se, além disso, `retired_at` estiver vazio. Sem o ID, descarte o arquivo.
- Retirada: com `retired_at` preenchido, ela vale. Vazio, repita `retire-credential`.

Se o processo morrer sem responder, o ID não foi informado. Guarde o `id` de cada emissão: na lista, um ID que não consta dos seus registros é candidato a órfão. Confirme com quem mais opera o cliente que ninguém o emitiu antes de retirá-lo. O horário de criação não identifica a credencial; sem essa confirmação, não retire. O arquivo que sobrou não diz a qual ID pertence.

## Recusas

| `error.code` | Saída | Situação |
| --- | --- | --- |
| `invalid_uuid`, `invalid_redirect_uri` | 3 | argumento inválido |
| `secret_destination_error` | 3 | diretório ou caminho fora das regras |
| `secret_file_exists` | 4 | já há arquivo ou link no destino |
| `not_found` | 4 | trio ou credencial fora do escopo, ou cliente público |
| `credential_limit` | 4 | já há duas vigentes |
| `realm_unavailable` | 4 | realm inativo em cadastro ou emissão |
| `operator_required` | 4 | login sem `idp_operator` |
| `secret_delivery_error` | 5 | falha ao gravar; a credencial não foi criada |
| `unsafe_database_logging` | 5 | login do operador com log de parâmetros |
| `commit_unknown` | 5 | commit sem confirmação |
| `unconfirmed_record` | 5 | a releitura não bateu com o que foi gravado; nada foi alterado |
| `database_schema_error` | 5 | V020 não aplicada |

## Limites

- A trava do realm fica tomada enquanto o arquivo é gravado, e os logins do realm esperam. Use disco local.
- A ACL é lida no macOS. No Linux, a ACL POSIX não passa do modo de grupo, que é conferido; ACLs NFSv4 e de sistemas de arquivos de rede não são lidas.
- A conferência do diretório e a criação não são atômicas. Só o próprio operador ou o root podem trocar o caminho entre as duas; a criação continua recusando arquivo ou link no nome final.
- O processo precisa de um usuário com nome no sistema; um UID sem cadastro é recusado.
- O segredo passa por uma `String` da JVM, que não é apagada da memória.
- Quem tem `idp_operator` pode chamar as funções da V020 direto, sem as conferências da CLI. O banco ainda garante o tipo do cliente, o limite de duas, a auditoria e a retirada definitiva.

## Implantação e reversão

Aplique a V020 antes de usar estes comandos. `client create` e `client get` não dependem dela. Voltar o código desta CLI não remove clientes nem credenciais: retire antes as credenciais que não devem continuar valendo. Em banco que parou na V020, antes de subir um servidor anterior, siga o [recuo do servidor](oauth-confidencial.md#recuo-do-servidor-mantendo-a-v020), cuja receita de suspensão é exclusiva da V020.

Esse recuo do servidor é histórico e exclusivo da V020. Não o aplique a um banco com a V021 ou migração posterior, em especial a V024, nem rode nela migrador, bootstrap ou matriz anteriores. Preserve dados, ACLs, guardas e migrador atuais. Para V024, o único recuo documentado é só da aplicação, conforme o [guia de introspecção](oauth-introspeccao.md#recuo-só-da-aplicação).
