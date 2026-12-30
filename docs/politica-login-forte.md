# Política de login forte

A V029 permite inscrever o segundo fator de uma conta. A política de login é independente e opcional. Somente um operador SQL pode definir a exigência, por um de três escopos.

| Escopo | UUID informado | Alcance |
| --- | --- | --- |
| `realm` | do realm | aquele realm |
| `master` | da master inicializada | o realm master inteiro |
| `installation` | da master inicializada | todos os realms, inclusive os criados depois |

```sh
clojure -M -m poc-idp.cli mfa policy <realm|master|installation> <uuid> <require|relax>
```

A master precisa existir antes de selecionar `master` ou `installation`. Vínculo ao console ou delegação local não concede essa autoridade. A política de instalação e a política da master usam o mesmo UUID, mas são regras distintas. Ligar ou desligar uma não altera a outra.

## Regra pedida e exigência efetiva

O campo `policy_required` da saída do comando repete a regra pedida para o escopo informado. Ele não diz se uma conta precisa de segundo fator. Um `false` depois de `relax` não significa que as contas voltaram a entrar só com senha.

A exigência efetiva é a soma das causas abaixo. Basta uma delas.

- A conta tem fator confirmado.
- A conta é a do titular vigente do mandato master.
- O realm da conta tem política `realm` ativa.
- A conta é do realm master e a política `master` está ativa.
- A política `installation` está ativa.

A política de instalação é consultada em cada decisão. Um realm criado depois a herda sem receber cópia do valor. Não existe efeito por nome de realm. Inscrever o fator não fortalece uma sessão aberta. A sessão forte só nasce em um novo login com o segundo fator.

## Antes de ativar

### V033 e migração

A política de instalação depende da migração `V033__installation_mfa_policy`. Sem ela, a resposta depende do esquema. Com esquema na V032, a função existe e recusa o escopo `installation` com `22023`. Com esquema anterior à V032, a função nem existe e o banco falha com `42883`, ou com `3F000` quando falta também o esquema `idp_installation`.

A CLI compatível somente com V032 aceita `realm` e `master`; ela trata `installation` como erro de uso e não altera essa regra. A CLI desta revisão reconhece `installation` com a V033.

A V033 amplia o escopo aceito nos eventos sem apagar o histórico e recria a função e o predicado. Pode ser reaplicada. A parte de política não liga regra nem remove sessões.

Na primeira aplicação, a alteração da tabela de eventos segura uma trava exclusiva até o fim da transação de `migrate`. Logins e mudanças de política esperam nesse intervalo. Não execute `migrate`, bootstrap ou matriz anteriores à V033, que não conhecem a política de instalação.

Retire de operação os leitores incompatíveis com a política, como o leitor antigo de contas descrito no [mandato da instalação](mandato-instalacao.md). A proteção do banco não alcança leituras feitas fora das suas funções e gatilhos.

### Aptidão

A função confere a aptidão no momento do pedido. Só o pedido que passa a exigir depende dela.

Nos escopos `realm` e `master`, o realm precisa estar ativo e ter ao menos uma conta ativa com fator confirmado. Se o realm é o master, o titular vigente também precisa estar ativo e ter fator, inclusive no escopo `realm`.

No escopo `installation`, o titular vigente precisa estar ativo, com fator, no realm master ativo. Cada realm ativo que tenha contas ativas precisa de ao menos uma conta ativa com fator. Realm inativo ou sem conta ativa não impede a ativação. Um realm apto pode ter outras contas sem fator, que deixam de entrar até concluir a inscrição.

O operador pode ler o estado de realms e contas, mas não os fatores. A V005 concede `SELECT` em `realms` e `realm_users` ao papel `idp_operator`, e a V028 concede somente as colunas `id`, `realm_id` e `administrator_user_id` da master. A consulta não revela se uma pessoa tem fator, e evento ausente não demonstra estado atual. As consultas abaixo levantam o titular e os realms que entram na conferência.

A fixture usa `idp_admin` como exemplo de operador. Em cada instalação, execute `has_table_privilege(current_user, 'public.realms', 'SELECT')`, `has_table_privilege(current_user, 'public.realm_users', 'SELECT')` e `has_column_privilege(current_user, 'idp_installation.master', 'administrator_user_id', 'SELECT')` sob o login efetivo configurado e confirme que ele alcança `idp_operator`; associação nominal não prova os privilégios efetivos. Não conceda leitura dos fatores.

```sql
SELECT m.id AS instalacao, m.administrator_user_id AS titular,
       r.active AS realm_master_ativo, u.active AS titular_ativo
  FROM idp_installation.master m
  JOIN public.realms r ON r.id = m.realm_id
  LEFT JOIN public.realm_users u ON u.realm_id = m.realm_id AND u.id = m.administrator_user_id;

SELECT r.id, r.display_name, count(*) AS contas_ativas
  FROM public.realms r
  JOIN public.realm_users u ON u.realm_id = r.id AND u.active
 WHERE r.active
 GROUP BY r.id, r.display_name
 ORDER BY r.id;
```

A primeira consulta mostra o UUID da instalação mesmo sem titular. Depois de um `revoke` do mandato, `titular` e `titular_ativo` ficam vazios, e o UUID continua servindo para `relax`.

A segunda consulta mostra onde é preciso haver uma conta apta, não se ela existe. Confirme com as pessoas titulares das contas que a inscrição foi concluída. Uma recusa não diz qual condição ou realm faltou.

### Verificador

Confirme que o verificador está em operação e que todas as réplicas recebem a mesma `IDP_MFA_ENCRYPTION_KEY`, conforme o [pool do verificador](segundo-fator.md#pool-do-verificador-implantação-e-recuo). A função de política não confere essas duas condições. Sem o verificador, a interface MFA fica indisponível e contas que exigem fator podem não conseguir entrar.

## Inscrição e recuperação sem sessão

A rota `/realms/<realm>/mfa` não exige sessão nem cria uma. Ela só existe com o verificador configurado e origem pública HTTPS. A primeira inscrição pede e-mail, senha e uma autorização emitida pelo operador. A senha sozinha não basta. O guia da [inscrição pelo titular](inscricao-mfa.md) descreve os fluxos.

Com a política de instalação ativa, um realm vazio ou criado depois depende desse caminho. O operador cria a conta, emite a autorização e a entrega pelos cuidados da [emissão pelo operador](segundo-fator.md#emissão-da-autorização-pelo-operador). O titular inscreve o fator e só então entra.

```sh
clojure -M -m poc-idp.cli user provision <realm-uuid> <email>
clojure -M -m poc-idp.cli mfa authorize <realm-uuid> <user-uuid> enrollment <arquivo-novo>
```

Quem perde o autenticador usa a senha com um código de recuperação, ou uma autorização de substituição (`replacement`) emitida pelo operador. A recuperação de senha não troca o fator. O titular da master segue os mesmos caminhos. Depois de atribuir o mandato, o operador autoriza a primeira inscrição do titular.

## Efeitos e disponibilidade

Ao passar a exigir, o banco remove somente as sessões de senha alcançadas pela política. No escopo `installation`, isso vale para todos os realms, inclusive os inativos. A remoção e o evento com a contagem real ficam na mesma transação. Relaxamento e pedido sem mudança não removem sessões. A política não altera épocas de autenticação.

A operação usa `READ COMMITTED`. Execute cada pedido em uma transação própria e confirme logo, porque as travas duram até o commit. A função devolve à conexão o `lock_timeout` anterior.

Os escopos `realm` e `master` travam a instalação e depois um realm. Cada espera tem teto de 5 segundos, sem ampliar um limite menor da conexão.

No escopo `installation`, todo pedido trava a instalação e só então lê a regra vigente. Apenas o pedido que passa a exigir trava também todos os realms. Nesse caso, logins, provisionamento e outras operações que dependem dessas travas esperam em toda a instalação.

`relax` e o pedido sem mudança, inclusive `require` com a política já ativa, não travam realms, não conferem aptidão e não removem sessões. Eles continuam conferindo o operador e o UUID e gravando o evento.

Todo pedido segura a trava da instalação até o commit. Outras mudanças de política, mudanças de mandato e criações de realm usam a mesma trava. Por isso um relaxamento ainda pode esperar por uma delas e falhar com `55P03`.

As esperas pelas travas consultivas somam um orçamento de 5 segundos, e um limite menor da conexão vale para cada uma. O prazo é conferido de novo antes de remover sessões e antes de gravar o evento. Esgotado o prazo, o pedido falha com `55P03` e nada é aplicado. O orçamento não limita a duração total do comando nem do commit.

Com muitos realms, o pedido que passa a exigir pode esgotar a tabela de travas do banco, dimensionada por `max_locks_per_transaction`, e falhar com `53200`. `relax` não depende da quantidade de realms. Ele ainda usa travas do banco e pode falhar com `53200` se outro uso tiver esgotado a tabela.

As sessões removidas não revogam JWTs que consumidores verificam apenas pela assinatura. Esses tokens podem continuar aceitos até `exp`. Introspecção, UserInfo e giro de refresh consultam o estado online. Uma transação com snapshot anterior ao commit, como um relatório ou backup em andamento, continua vendo o estado anterior. O relaxamento de instalação não espera os logins em andamento. Um login iniciado antes do commit do `relax` pode decidir pela regra anterior e ser recusado, mesmo que termine depois. Uma nova tentativa depois do commit já é avaliada pela regra relaxada. Restaurar um backup antigo traz de volta a política e as sessões daquele momento.

## Auditoria

A tabela `idp_installation.login_policy_events` registra cada mudança, pedido sem mudança e recusa de negócio (`rejected`) cuja transação seja confirmada. Um erro SQL, como `42501`, `22023`, `25000`, `55P03` ou `53200`, reverte a transação e não deixa evento. A recusa no escopo `installation` não registra qual realm faltou.

O operador SQL pode consultar somente as colunas de auditoria concedidas, filtrando pela correlação informada no comando. Não use escrita direta na tabela.

```sql
SELECT event_id, scope, target_id, actor_role, connection_role, result, required, changed,
       sessions_removed, correlation, occurred_at
  FROM idp_installation.login_policy_events
 WHERE correlation = :'correlation'::uuid
 ORDER BY event_id;
```

Nenhuma linha não prova que a solicitação não chegou ao banco, pois uma transação revertida não deixa trilha. Várias linhas ou resultados incompatíveis também não identificam com certeza uma única chamada. Ausência ou ambiguidade mantém o resultado incerto. Não repita automaticamente. Se decidir tentar de novo, faça isso de propósito com uma correlação nova e consulte essa correlação.

## Recuo

O recuo é por ajuste de política. O operador desativa a exigência pelo mesmo escopo e UUID, sem trocar o servidor nem o esquema. Relaxar não depende de aptidão nem de titular apto. Ele remove só a causa daquela política. Fator confirmado, titular vigente e as demais políticas continuam valendo.

O relaxamento não reativa sessões encerradas, nem as concessões e os refresh tokens que dependiam delas. A remoção do `EXECUTE` do operador para `set_mfa_login_policy` impede a administração normal. A V028 recusa um grant inesperado da função. Não edite o estado configurado diretamente.

A proteção das migrações é limitada e não substitui esse recuo. O migrador do catálogo anterior, até a V031, foi testado em banco descartável com uma política de realm ativa e sem as concessões novas ao operador. A primeira passagem pela V006 o recusou com `42501`, em mensagem que cita `idp_api.mfa_step_valid`. A transação foi desfeita e o login só com senha continuou recusado. A V006 reúne os problemas encontrados numa mensagem, então o teste não mostra que essa era a única causa. Ele cobre só o escopo `realm`, não cobre o migrador até a V032 e não torna suportado o recuo do servidor.
