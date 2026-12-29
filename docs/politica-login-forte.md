# Política de login forte

A V029 permite inscrever o segundo fator de uma conta. A política de login é independente e opcional. Somente um operador SQL pode definir a exigência por UUID de realm ou pelo UUID da master já inicializada. A master precisa existir antes de selecionar o escopo `master`; vínculo ao console ou delegação local não concede autoridade. Depois de atribuir o mandato, o operador autoriza a primeira inscrição do titular. Quem perde o autenticador usa a senha com um código de recuperação, ou uma autorização de substituição emitida pelo operador; a recuperação de senha não troca o fator.

A exigência efetiva é aditiva. A conta com fator confirmado exige sessão forte. Inscrever o fator não fortalece sessão aberta: a sessão forte só nasce em um novo login com o segundo fator. O titular vigente da master também exige sessão forte. Uma política ativa de realm exige o segundo fator no realm inteiro. Uma política ativa da master exige o fator no realm master inteiro. Não existe efeito por nome nem piso global de instalação. Para endurecer qualquer escopo sobre o realm master, o titular vigente precisa estar ativo e inscrito com fator confirmado.

Antes de ativar uma política, retire de operação os leitores incompatíveis com esta versão, como o leitor antigo de contas descrito no [mandato da instalação](mandato-instalacao.md): a proteção do banco não alcança leituras feitas fora das suas funções e gatilhos.

Antes de ativar uma política, confirme que o realm está ativo e tem ao menos uma conta ativa com fator confirmado. Se esse realm é o master, o titular vigente também precisa estar ativo e ter fator, inclusive quando se altera o escopo `realm`. Manutenção e relaxamento não dependem dessa condição. Relaxar remove só a causa daquela política: fator confirmado e titular vigente continuam exigindo sessão forte, e sessões encerradas não são recriadas. A política não altera épocas de autenticação. Ao ativar, só remove sessões de senha do realm afetado na mesma transação.

A V032 registra em `idp_installation.login_policy_events` cada mudança, no-op e recusa de negócio (`rejected`) cuja transação seja confirmada. Entre as recusas, só a de negócio confirmada tem evento: um erro SQL, como `42501`, `22023`, `25000` ou `55P03`, reverte a transação e não deixa evento. A operação usa `READ COMMITTED`, trava primeiro a instalação e depois o realm, e limita a espera por trava a 5 segundos, sem ampliar um limite menor configurado na conexão, ao qual volta no retorno. O teto vale para cada aquisição de trava; não limita a duração total da operação. Sem o verificador, a interface MFA fica indisponível e contas que exigem fator podem não conseguir entrar. Confirme a disponibilidade operacional do verificador antes do endurecimento.

O operador SQL pode consultar somente as colunas de auditoria concedidas, filtrando pela correlação informada no comando. Não use escrita direta na tabela.

```sql
SELECT event_id, scope, target_id, actor_role, connection_role, result, required, changed,
       sessions_removed, correlation, occurred_at
  FROM idp_installation.login_policy_events
 WHERE correlation = :'correlation'::uuid
 ORDER BY event_id;
```

Nenhuma linha não prova que a solicitação não chegou ao banco, pois uma transação revertida não deixa trilha. Várias linhas ou resultados incompatíveis também não identificam com certeza uma única chamada. Ausência ou ambiguidade mantém o resultado incerto. Não repita automaticamente: se decidir tentar de novo, faça-o deliberadamente com uma correlação nova e consulte essa correlação.

As sessões removidas não revogam JWTs que consumidores verificam apenas pela assinatura. Esses tokens podem continuar aceitos até `exp`; introspecção, UserInfo e giro de refresh consultam o estado online.

## Recuo

O recuo é por ajuste de política: o operador desativa a exigência pelo mesmo escopo e UUID, sem trocar o servidor nem o esquema. Isso não recria nem reativa sessões encerradas ou outros artefatos, e fator confirmado e titular vigente continuam exigindo sessão forte. A remoção do EXECUTE do operador para `set_mfa_login_policy` impede a administração normal; a V028 recusa um grant inesperado da função e o estado configurado não deve ser editado diretamente.

A proteção das migrações é limitada e não substitui esse recuo. O migrador do catálogo anterior, até a V031, foi testado em banco descartável com uma política de realm ativa e sem as concessões novas ao operador: a primeira passagem pela V006 o recusou com `42501`, em mensagem que cita `idp_api.mfa_step_valid`, a transação foi desfeita e o login só com senha continuou recusado. A V006 reúne os problemas encontrados numa mensagem, então o teste não mostra que essa era a única causa; ele cobre só o escopo `realm` e não torna suportado o recuo do servidor. Não execute `migrate`, bootstrap ou matriz anteriores.
