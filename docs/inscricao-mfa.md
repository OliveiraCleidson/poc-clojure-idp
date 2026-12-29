# Inscrição do segundo fator pelo titular

A rota `/realms/<uuid>/mfa` deixa o titular da conta inscrever, substituir e recuperar o TOTP. As regras de
autorização, cota e auditoria são as de [segundo fator](segundo-fator.md); esta página cobre só a interface web.

## Quando a rota existe

A rota responde quando as três condições valem juntas:

- o verificador MFA está aberto (veja [o pool do verificador](segundo-fator.md#pool-do-verificador-implantação-e-recuo));
- a origem pública (`IDP_PUBLIC_ORIGIN`) é HTTPS;
- os cookies do servidor são `Secure`.

Fora disso, `/mfa` responde 404 e o login comum não mostra o atalho. Com as condições atendidas, a tela de login do realm
exibe "Configurar ou recuperar o código de verificação". A rota não exige sessão e não cria nenhuma.

## Fluxos

**Inscrever ou substituir com autorização do operador**

1. O titular informa e-mail, senha e a autorização recebida do operador.
2. A resposta mostra o segredo em Base32, uma única vez. O cadastro no autenticador é por entrada manual: TOTP,
   SHA-256, 8 dígitos, período de 30 segundos. Não há QR.
3. O titular informa o código do autenticador. A confirmação troca o fator, encerra as sessões e mostra oito códigos de
   recuperação, uma única vez. Para entrar, use o próximo código do autenticador: o da confirmação já foi consumido.

A autorização do operador é emitida fora desta interface.

**Substituir com código de recuperação**

1. O titular informa e-mail, senha e um código de recuperação.
2. A resposta redireciona para a própria rota e guarda a autorização temporária num cookie. Ela não aparece na tela.
3. O titular informa a senha de novo. Daí em diante o fluxo é o dos passos 2 e 3 acima.

"Descartar a recuperação" remove o cookie, sem cancelar a autorização no banco. Enquanto o cookie existir, a rota não
aceita a autorização digitada, outro código de recuperação nem uma confirmação pendente.

## Formulário, cookies e respostas

Cada POST leva o campo `action` e exatamente os campos abaixo. Campo ausente, repetido ou a mais, query string, outro
tipo de conteúdo ou corpo acima do limite do servidor são recusados antes de qualquer operação.

| `action`  | Campos além de `action` e `csrf`        |
|-----------|-----------------------------------------|
| `begin`   | `email`, `password`, `authorization`    |
| `recover` | `email`, `password`, `code`             |
| `replace` | `email`, `password`                     |
| `confirm` | `code`                                  |
| `discard` | nenhum                                  |

O POST exige `Origin` igual à origem pública e o `csrf` igual ao do cookie, comparado em tempo constante.

Os três cookies são `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, com `Path=/` e sem `Domain`. O nome leva a
função e o realm:

| Cookie                           | Conteúdo                                  | Duração |
|----------------------------------|-------------------------------------------|---------|
| `__Host-idp-mfa-csrf-<realm>`    | CSRF próprio desta rota                   | sessão do navegador |
| `__Host-idp-mfa-recovery-<realm>`| autorização obtida por recuperação        | até 15 minutos |
| `__Host-idp-mfa-proof-<realm>`   | conta, tentativa e prova da inscrição     | até 10 minutos |

A autorização de recuperação e a prova nunca vão em URL nem em campo do formulário. O prazo dos dois cookies segue o do
banco, com 30 segundos de folga.

As telas não têm script, não carregam terceiros, não podem ser enquadradas e saem com `no-store`. Toda recusa do
adaptador tem a mesma resposta 403, sem revelar o estado da conta. Indisponibilidade responde 503 sem detalhe. O log da
requisição e as escritas auditadas levam a mesma correlação.

## Quando o prazo está no fim

Começar e usar o código de recuperação só avançam se, ao responder, ainda restar duração para o cookie da etapa
seguinte. Sem ela, a rota responde 409: não mostra o segredo nem o formulário de confirmação, não redireciona, remove os
cookies de recuperação e de prova e mantém o CSRF. O banco já gravou o que aceitou: a inscrição pendente fica até vencer
e o código de recuperação informado não vale de novo. Peça uma nova autorização ao operador; no caso de recuperação,
também é possível aguardar o vencimento (até 15 minutos) e usar outro código.

## Quando uma resposta se perde

**Depois de enviar o código de recuperação.** O código pode ter sido gasto. Se o pedido não chegou a ser aceito, ele
continua valendo; se foi aceito, há uma autorização vigente no banco que o navegador não recebeu. A tela não permite
saber qual dos casos ocorreu; o evento `mfa_recover` mostra o aceite. Aguarde o vencimento (até 15 minutos) ou peça uma
nova autorização ao operador. Repetir um código enquanto há autorização vigente gasta a cota; esgotada a cota, a espera
passa dos 15 minutos.

**Depois de começar, sem anotar o segredo.** O segredo não é mostrado de novo. No caminho da autorização do operador,
comece outra vez com ela, se ainda valer, ou peça outra. No caminho da recuperação, o cookie da autorização sai do
navegador assim que a tela do segredo é entregue: peça uma nova autorização ao operador, ou aguarde o vencimento e use
outro código.

**Depois de confirmar.** Não repita a troca nem apague a entrada do autenticador: o fator pode já ser o novo. A repetição
é recusada e não entrega os códigos de novo. Se o evento da troca existir, entre com o próximo código do autenticador.
Os códigos de recuperação perdidos não são recuperáveis: uma nova substituição, autorizada pelo operador, gera uma lista
nova.

### Consulta e reemissão pelo operador

Para saber o que foi aceito, o operador lista os eventos do realm:

```bash
clojure -M -m poc-idp.cli user events '<uuid-do-realm>'
```

Na conta (`user_id`) e no horário da tentativa, `mfa_recover`, `mfa_enroll` e `mfa_replace` indicam o uso do código, a
inscrição e a substituição confirmadas. A `correlation` do evento é a mesma da linha do log daquela requisição.

A nova autorização do operador é auditada como `mfa_authorize`, descarta a inscrição pendente e zera a contagem de
confirmações. Ela não devolve o código gasto nem a cota de recuperação. Esta interface não a emite.

## Limites

- Há um fluxo pendente por realm em cada navegador. Começar de novo, inclusive em outra aba, substitui a prova anterior.
- A duração do cookie é o prazo do banco medido pelo relógio da aplicação, menos 30 segundos. A folga não garante o
  prazo com qualquer diferença entre os relógios. Com a aplicação atrasada mais de 30 segundos, o cookie dura além do
  prazo do banco, que recusa a operação; com a aplicação adiantada, a duração encolhe e pode chegar a zero, com a
  resposta 409 acima. Mantenha os relógios sincronizados.
- As cotas são as do banco e não são zeradas por recarregar a tela ou começar de novo.
- A interface não remove o fator e não tem QR.
