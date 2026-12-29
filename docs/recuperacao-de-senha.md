# Recuperação de senha (AUTH-03/04)

A pessoa pede pelo realm, o comando `mailer run` envia o código ao [coletor local](smtp-local.md) e ela define a senha
nova com um `POST`. Não há envio real nem página.

## Uso

Os dois pedidos são `POST` de formulário, com `Origin` e CSRF do realm (o cookie vem do `GET login`).

| Caminho | Campos | Resposta |
|---|---|---|
| `/realms/<r>/recovery` | `csrf`, `email` | `202` com corpo fixo para conta ativa, ausente, suspensa ou acima do limite; a mensagem não promete envio e orienta tentar mais tarde |
| `/realms/<r>/recovery-consume` | `csrf`, `code`, `new_password` | `303` para `login`, sem cookie de sessão |

| Recusa | Quando |
|---|---|
| `400` | campo ausente ou repetido, e-mail malformado, senha vazia |
| `403` | origem ou CSRF; no consumo, código inexistente, vencido, usado, superado ou acima do limite, sempre iguais |
| `413` | corpo acima de 8 KiB |
| `503` | banco indisponível, Argon2id ocupado ou log do banco podendo registrar parâmetros |

O código só trafega no corpo do `POST`, nunca na URL. O log HTTP não leva código, senha nem endereço.

## Regras

- Admissão serializada por realm e endereço normalizado: 3 pedidos em 15 minutos, sem a trava do realm.
- **O `202` não garante emissão.** A gravação espera 1 ms por uma trava; se outra transação segura a linha do realm
  (`FOR UPDATE`) ou há contenção, o pedido não é admitido: mesma resposta, sem linha e sem gastar a cota. Pode ser
  preciso pedir de novo. O prazo de trava anterior é restaurado, e qualquer outro erro continua aparecendo.
- A emissão guarda conta e gerações como retrato, sem FK para a conta. Uma trava na linha do titular não atrasa o
  pedido, que responde o mesmo para ativa, ausente e suspensa.
- Cada emissão vale 30 minutos e tem até 3 envios. Um pedido novo não invalida o anterior.
- Gastas as cinco verificações, a emissão não é mais reservada nem preparada para reenvio. O consumo da quinta em
  curso continua.
- Até 5 verificações por emissão, identificada pelo localizador do código. O contador é próprio: `login_attempts`
  não é lido nem escrito.
- O código é verificado antes do Argon2id. O consumo toma a trava do realm, relê tudo em `READ COMMITTED` e grava
  no mesmo commit o hash, a geração da conta, a revogação das sessões, o consumo e o evento `recover_password`.
- O consumo não cria sessão. A geração nova invalida as outras emissões da conta, como também fazem a troca de
  senha, o "encerrar todas as sessões", a suspensão e a desativação do realm.
- Quem esgotou as tentativas de login continua esperando a janela de 15 minutos depois de recuperar a senha. O
  formulário de login avisa, em termos gerais e para todos.

### Como o consumo preserva o limite

`check_password_recovery` grava `verified_at` somente quando o código confere dentro das cinco verificações, e
`consume_password_recovery` recusa emissão sem `verified_at`. Chamar o consumo direto, sem verificação aceita, não
testa palpites. Como o digest é gravado uma vez e as duas funções o comparam, o código consumido é o verificado.
Verificações simultâneas disputam a linha, e o limite é reavaliado depois da espera.

Cada verificação conta, inclusive a certa. Se a quinta passa e o consumo não acontece (Argon2id ocupado, banco
indisponível), o `POST` seguinte é recusado e é preciso pedir outro código. `verified_at` permanece: o runtime,
chamando o consumo direto, ainda aceita esse código até o prazo ou a mudança de geração.

## Fronteira de confiança

- **Runtime (web).** Só executa pedido, verificação e consumo; não lê a tabela, não prepara e não tem a chave. É o
  papel confiável que gera o Argon2id: o banco não o confere. Comprometido, ele pode definir a senha da conta de
  qualquer código válido que veja passar (e já pode inserir sessões).
- **Emissor da recuperação.** A credencial dele é autoridade de emissão: com a chave, ele deriva o código de
  qualquer emissão pendente e pode consumi-lo pelo `POST` público. Quem controla os dois pode tomar qualquer conta
  ativa.
- **Emissor de convites.** Não reserva, prepara nem conclui recuperação.
- **Superusuário e migrador** são a manutenção confiável.

## Credenciais

| Capacidade | Papel | Executa |
|---|---|---|
| Web | login do runtime | pedido, verificação e consumo |
| Emissor de convites (V013) | `idp_mailer` | só os atos de convite |
| Emissor da recuperação (V014) | `idp_recovery_issuer` | só `claim`, `prepare` e `finish` da recuperação |

- O DBA cria um login próprio, membro só de `idp_recovery_issuer`, com `log_parameter_max_length` e
  `log_parameter_max_length_on_error` em `0` no banco.
- Bootstrap, `migrate` e a matriz recusam (`42501`) qualquer vínculo que junte web ou emissão da recuperação a outra
  autoridade do serviço, inclusive `SET` sem herança e nos dois sentidos: a ACL nominal não muda, o alcance sim.

## Envio por e-mail

```sh
clojure -M -m poc-idp.cli mailer run   # o mesmo comando dos convites
```

| Variável | Uso |
| --- | --- |
| `IDP_RECOVERY_DATABASE_URL`, `_USER`, `_PASSWORD` | login membro só de `idp_recovery_issuer`; a URL aceita `IDP_DATABASE_URL` |
| `IDP_RECOVERY_CODE_KEY` | chave do código: base64 padrão de 32 bytes ou mais |

SMTP, remetente e origem são os dos [convites](convite.md#entrega-por-e-mail-v013), que continuam com o próprio login e
não recebem chave nem privilégio. Gere a chave no cofre de segredos (por exemplo, `openssl rand -base64 32`), entregue-a
só ao processo do emissor, por variável de ambiente, e use a mesma em todos os emissores. A web não a lê.

| Configuração da recuperação | Efeito |
| --- | --- |
| nenhuma das quatro variáveis | o comando faz só os convites, com a saída da V013 |
| falta URL, usuário, senha ou chave | convites seguem; `data.recovery.status` = `incomplete_configuration`; nada reservado |
| completa, com chave inválida | `configuration_error` antes de abrir o banco, sem convites |
| completa, com login sem privilégio ou log de parâmetros ligado | convites primeiro; depois `database_permission_error` ou `unsafe_database_logging`, sem reservar |

No `mailer run`, a URL efetiva de cada emissor, inclusive a de `IDP_DATABASE_URL`, não pode trazer usuário ou senha
(parâmetro, `service` ou antes do `@`): no pgJDBC ela prevaleceria sobre o login dedicado. A recusa é
`configuration_error`, antes de abrir o banco e de reservar qualquer fila, e não repete a URL.

Se a passada da recuperação falhar, o comando sai com o erro e não imprime o resultado dos convites, que já está gravado
(`delivery list`).

### Uma passada

Depois dos convites, o emissor trata o que está elegível e termina; para em 100 itens (`data.recovery.more`). Cada
operação (reserva, preparo, conclusão) é uma transação breve que antes confere se a conexão pode registrar parâmetros.
O SMTP acontece fora de transação.

1. `claim`: reserva de 40 s, ou descarte.
2. O emissor deriva o código e passa só o SHA-256 ao `prepare`, que revalida conta, realm, endereço e gerações, grava o
   digest uma vez e devolve o destinatário.
3. SMTP, e `finish` da tentativa vigente.

`data.recovery.results` traz `attempt`, `send` (`accepted`, `temporary`, `permanent` ou `uncertain`), `stage`, `code` e
`finish` (`recorded` ou `stale`); ou `discarded` com o motivo (`expired`, `consumed`, `superseded`,
`verification_limit`, `digest_mismatch`, `lease_expired`); ou `prepare: stale`. Não traz destinatário, código, emissão
nem tentativa. Não há `delivery list` nem reprocessamento de recuperação: a pessoa pede outra.

### Mensagem

Assunto fixo `Recuperação de senha`. O corpo traz a organização, o código, o endereço do `POST` de consumo, o do login
(cookie CSRF) e a validade. O código não vai em URL. O `Message-ID` é `<recovery_id@domínio do remetente>`.

### Código

- Formato: `v1.<recovery_id em 32 hex>.<43 caracteres base64url>`.
- MAC: HMAC-SHA-256(K, `"poc-idp\0password-recovery\0v1\0" realm "\0" recovery_id`), com os UUIDs na forma canônica.
- O banco guarda só o SHA-256 do código. Quem lê a tabela não o reconstrói sem a chave.

### Falhas, retomada e troca de chave

- Temporária ou incerta espera 1 e depois 5 minutos; são até 3 envios. Permanente para na primeira.
- Reserva abandonada volta após 40 s e gasta tentativa. A retomada envia o mesmo código, com o mesmo `Message-ID` e a
  mesma validade, que nunca é estendida. Duplicata é possível; o consumo continua único.
- Troca de senha, "encerrar todas as sessões", suspensão, desativação do realm ou consumo antes do envio descartam a
  pendência como `superseded` ou `consumed`. Depois do envio, o código já recebido deixa de valer.
- Um pedido novo não invalida o código anterior.
- **Trocar a chave** encerra, sem envio, cada emissão que já tinha digest e volta para reenvio (`digest_mismatch`), e o
  código já enviado dela deixa de valer. Emissões já entregues continuam consumíveis; as ainda não preparadas saem com a
  chave nova. Não há versão de chave nem duas chaves simultâneas: emissores com chaves diferentes invalidam emissões.

## Implantação

1. DBA: reaplicar o bootstrap, que cria `idp_recovery_issuer`.
2. DBA: criar o login do emissor, `GRANT idp_recovery_issuer TO <login>` e zerar os dois limites neste banco:
   `ALTER ROLE <login> IN DATABASE <banco> SET log_parameter_max_length = 0;` e o mesmo para
   `log_parameter_max_length_on_error`.
3. `migrate` aplica a V014.
4. DBA: reaplicar a matriz de grants. Sem ela o pedido e o consumo respondem `503`.
5. Configurar a chave e a credencial no emissor.

## Reversão

Pare o emissor e retire dele as variáveis da recuperação. Voltar o código não basta: a conferência anterior não
conhece as funções nem os privilégios e o `migrate` antigo recusa o banco. Antes dele, o DBA executa:

```sql
BEGIN;
DROP FUNCTION idp_api.request_password_recovery(uuid, text);
DROP FUNCTION idp_api.check_password_recovery(uuid, text);
DROP FUNCTION idp_api.consume_password_recovery(uuid, text, text, uuid);
DROP FUNCTION idp_api.claim_password_recovery();
DROP FUNCTION idp_api.prepare_password_recovery(uuid, uuid, bytea);
DROP FUNCTION idp_api.finish_password_recovery(uuid, uuid, text, text, integer);
REVOKE ALL ON public.password_recoveries FROM idp_api_owner;
REVOKE SELECT (session_epoch) ON public.realms FROM idp_api_owner;
REVOKE USAGE ON SCHEMA idp_api FROM idp_recovery_issuer;
COMMIT;
```

A tabela fica sem uso, a restrição ampliada e os eventos `recover_password` ficam, e as senhas já recuperadas
continuam valendo. Faça esta reversão antes das anteriores.

### Voltar à V014 depois de reverter

**A volta reaproveita a tabela preservada.** Reaplicados bootstrap, `migrate` e grants, as emissões ainda no prazo de
30 minutos, sem consumo e com as mesmas gerações voltam a valer: as `pending` e `sending` são reservadas e enviadas, e
os códigos já recebidos voltam a ser aceitos.

**Em reversão por incidente, encerre-as** com o emissor parado, antes de voltar (pode ser logo depois do `COMMIT`
acima):

```sql
UPDATE public.password_recoveries
   SET status = CASE WHEN status IN ('pending', 'sending') THEN 'cancelled' ELSE status END,
       attempt_id = NULL, lease_expires_at = NULL,
       expires_at = least(expires_at, clock_timestamp())
 WHERE consumed_at IS NULL;
```

Nenhuma delas é reservada, enviada ou consumida depois; quem precisar pede outra. Se o incidente expôs a chave ou a
credencial do emissor, troque também as duas: trocar só a chave não invalida os códigos já entregues.

## Limites

- A chave do endereço é SHA-256 sem segredo: é um pseudônimo, **não anonimiza**. Quem lê a tabela pode testar
  endereços candidatos, e a conta, quando existe, está identificada por `user_id`.
- Não há limite por IP. A tabela cresce por endereço distinto e não tem limpeza.
- Recuperação e convites rodam em sequência: uma passada longa de convites atrasa o código, que vale 30 minutos.
- A validação é contra o coletor sintético, sem TLS nem autenticação SMTP. Não há envio real.
- A igualdade de tempo entre conta presente e ausente não foi medida.
- Não há página, aviso de senha trocada nem política de senha além de não vazia.
