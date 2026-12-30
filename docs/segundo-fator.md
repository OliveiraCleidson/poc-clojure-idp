# Segundo fator (TOTP)

A `V029` guarda o fator confirmado em `mfa_factors`. Só o verificador, com login próprio e membro de
`idp_mfa_verifier`, chama as funções do fator; nenhum serviço lê as tabelas. Sessão de conta com fator nasce só por
`publish_mfa_session` ou, em todo login com código nas telas do pedido OAuth da revisão atual, por
`publish_bound_mfa_session` (`V030`),
que a chama e [vincula a sessão ao pedido](oauth-intencao.md#segundo-fator). O operador emite a autorização
[pela CLI](#emissão-da-autorização-pelo-operador), e o titular inscreve, substitui e recupera o fator na rota
`/realms/<uuid>/mfa` ([inscrição pelo titular](inscricao-mfa.md)); as duas passam por `poc-idp.mfa-enrollment`. Ao
iniciar `serve`, a CLI abre e confere o verificador opcional e o passa ao handler; só os dois logins e a rota do titular
recebem acesso ao fator.

Desde a `V032`, o titular vigente do mandato e as contas alcançadas por uma política de login ativa também
precisam de sessão com segundo fator, mesmo antes de inscritos ([política de login forte](politica-login-forte.md)).

## Inscrição e substituição

O operador emite uma autorização curta (`authorize_mfa_enrollment`) e entrega o segredo fora de banda. O verificador,
que já comprovou a senha, inicia (`begin_mfa_enrollment`), pede o desafio (`mfa_enrollment_challenge`) e confirma
(`confirm_mfa_enrollment`). Só a confirmação troca o fator, encerra as sessões e grava oito códigos de recuperação.
Substituir sempre exige autorização, do operador ou de um código de recuperação; a senha sozinha não basta.

Cota da confirmação: 5 desafios por autorização e 5 por conta a cada 15 minutos. Iniciar de novo não zera nenhuma.
**Exceção:** uma autorização nova do operador, que é auditada como `mfa_authorize`, descarta a pendência e zera a
contagem da conta.

## Emissão da autorização pelo operador

```sh
clojure -M -m poc-idp.cli mfa authorize <realm-uuid> <user-uuid> <enrollment|replacement> <arquivo-novo>
```

Use `enrollment` para conta sem fator e `replacement` para conta com fator. O comando usa a conexão do operador
(`IDP_ADMIN_DATABASE_*`), com um login membro de `idp_operator` e os dois limites de log de parâmetros em 0. O arquivo
precisa ser novo, num diretório seu com modo 0700 e sem link no caminho. Ele nasce com 0600 e contém só o token, sem
quebra de linha. O token não aparece na saída.

### Antes de emitir e na entrega

- Confirme a identidade da pessoa titular por um meio que não dependa da senha nem da recuperação de senha, inclusive
  quando a conta for de um master.
- Entregue o token por um canal protegido e independente da recuperação de senha. Quem controla só o e-mail de
  recuperação não pode recebê-lo.
- O produto não avisa a pessoa titular. Antes de uso real, defina um aviso independente sobre a emissão, por canal
  diferente do da entrega.
- Para descartar o token, apague só o arquivo que o seu comando criou. Não apague nem sobrescreva arquivo de terceiro.

### Resultado

O envelope traz em `correlation` a mesma correlação do evento `mfa_authorize`, e em `data` o estado e a validade
(`expires_at`), quando conhecida.

| `state` | `error.code` | O que aconteceu |
| --- | --- | --- |
| `delivered` | (sucesso) | autorização gravada e token no arquivo |
| `not_issued` | por exemplo `purpose_mismatch`, `account_unavailable`, `secret_file_exists` | nada foi gravado |
| `unknown` | `commit_unknown` | pode ter sido gravada; nenhum token foi entregue |
| `issued_not_delivered` | `secret_delivery_error` | gravada, sem entrega confirmada |

Falhas anteriores à operação (uso, UUID, conexão ou operador recusado ao conectar) saem sem `state`; nada foi gravado.
Uma falha depois da gravação não desfaz a autorização, e o comando não repete nada sozinho.

Em `unknown` ou `issued_not_delivered`, procure a correlação em `user events <realm-uuid>` antes de decidir. Em
`unknown`, a ausência logo depois da falha não é definitiva, porque o servidor pode ainda estar executando o comando.

### Reemissão, validade e cotas

- A autorização vale por 15 minutos.
- Reemitir é uma decisão explícita, com arquivo novo. A emissão nova invalida a autorização anterior e a inscrição
  pendente. O fator vigente e as sessões só mudam na confirmação.
- A autorização nova admite 5 desafios e zera a contagem de confirmação da conta. Não devolve a cota de código de
  recuperação nem a de senha.
- Enquanto uma autorização de `replacement` vale, um código de recuperação correto é recusado sem ser gasto, e a
  tentativa cobra a cota de recuperação.

## Recuperação por código (AUTH-11)

Quem perdeu o autenticador usa a senha, comprovada pelo verificador, e um código de recuperação
(`redeem_mfa_recovery_code`). O verificador normaliza o código e entrega só o digest. O resultado é apenas uma
autorização de substituição de 15 minutos, usada no mesmo `begin`, desafio e confirmação acima. Nunca abre sessão.

- O código é apagado no uso. Enquanto houver autorização de substituição vigente, do operador ou de outro código, um
  código correto é recusado e não é gasto, mesmo que os desafios dela tenham acabado: o último pode estar sendo
  confirmado. A cota de recuperação é cobrada. Antes do prazo, só o operador reemite, com o evento `mfa_authorize`.
- Se a resposta do uso se perder, aguarde a autorização vencer (até 15 minutos) ou peça a reemissão ao operador.
  Repetir o código enquanto ela vale gasta a cota e pode prolongar a espera: esgotada a cota, o código só volta a ser
  aceito na janela seguinte.
- Até a confirmação, o fator, as sessões e os outros sete códigos continuam valendo. A confirmação encerra as sessões,
  troca a versão, gera oito códigos novos e exige novo login.
- Cota: 5 tentativas a cada 15 minutos por fator, separada da cota do TOTP. A recusa é cobrada e gravada; reinício ou
  autorização do operador não a devolvem. Só a troca confirmada do fator a recomeça.
- Toda recusa devolve nulo, sem dizer o motivo. O uso aceito grava o evento `mfa_recover` com a correlação, sem código
  nem digest.

## Pool do verificador: implantação e recuo

O pool do verificador (`poc-idp.mfa-pool`) exige que o login execute exatamente as sete funções acima: desafio,
as duas publicações, as três da inscrição e a recuperação. Ao iniciar `serve`, o processo abre o pool depois do runtime e do emissor M2M. Com as três variáveis da configuração MFA ausentes, o segundo fator permanece desligado; configuração parcial ou inválida, ou autoridade insuficiente, impede a subida. Com o verificador ativo, `IDP_PUBLIC_ORIGIN` precisa ser HTTPS. No desligamento, o servidor drena e para antes do fechamento dos pools; o fechamento do verificador tenta apagar a chave dedicada em memória.

A configuração MFA é ausente somente quando todas as variáveis estão ausentes: `IDP_MFA_DATABASE_USER`, `IDP_MFA_DATABASE_PASSWORD` e `IDP_MFA_ENCRYPTION_KEY`. Se qualquer uma for declarada, as três precisam estar presentes e válidas; vazio, parcial ou inválido recusa a inicialização. `IDP_MFA_DATABASE_URL` não é aceito: o pool usa a URL de runtime. O login/senha MFA precisam ser exclusivos e distintos dos de runtime, emissor M2M e operador. A chave é Base64 canônico de 32 bytes, externa, dedicada e diferente de `IDP_LOGOUT_PROOF_KEY`; não se usa a chave de logout. `IDP_PUBLIC_ORIGIN` deve ser HTTPS sempre que o verificador estiver ativo.

Pré-requisitos são esquema MFA aplicado (V029, V030 e migrações posteriores exigidas pelo binário), `idp_mfa_verifier` `NOLOGIN`, grant ao login dedicado e exatamente as sete assinaturas do contrato atual; o runtime e o emissor não podem alcançar nenhuma delas. `ready?` consulta somente o runtime; não comprova a disponibilidade contínua dos pools opcionais de emissor e verificador. Uma falha desses pools durante a inicialização impede `serve`.

Todas as instâncias ativas precisam receber a mesma `IDP_MFA_ENCRYPTION_KEY` protegida. Trocar a chave sem recriptografar os fatores existentes não é rotação suportada. Desligar MFA depois de inscrições confirmadas bloqueia novos logins dessas contas; nunca os faz voltar a aceitar só senha. Um recuo seguro precisa preservar a chave que decifra os fatores existentes e manter binário, esquema e grants compatíveis. A inicialização e a disponibilidade distribuída não foram provadas contra um banco real.
Um binário cujo pool espere só seis funções não é um recuo previsto: com as sete concessões, a abertura exige as sete assinaturas configuradas nesta base e falha fechada quando falta ou sobra autoridade.
