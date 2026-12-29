# Jornada entre duas réplicas web

O ensaio usa dois contêineres web da mesma imagem, com pools independentes, um PostgreSQL 17.6 descartável e apenas dados sintéticos. Para uma instância, consulte o [guia operacional](validacao-operacional.md).

## Como reproduzir

Em zsh, na raiz do projeto, com Docker em execução e as duas imagens já locais:

```sh
REPLICAS_IMAGE="$(docker image inspect poc-clojure-idp:local --format '{{.Id}}')" bash scripts/replicas-check.sh
```

- Requer `docker`, `python3` 3.9+ (só a biblioteca padrão), `perl`, `shasum` e a imagem PostgreSQL 17.6 local de ID
  `sha256:fd0bfa08287c27c8dc5187c93e041d60e6dac623a65117d3ac7f7e7988e01608`. O PostgreSQL só vai por ID:
  `REPLICAS_PG_IMAGE` aceita apenas outro `sha256:<64 hex>`, e tag é recusada. Todo `docker run` usa `--pull=never`:
  nada é instalado nem baixado.
- O produto é lido de dentro da imagem com o usuário dela. Qualquer arquivo ou diretório ilegível encerra com saída 2;
  listagem parcial nunca é aceita.
- `REPLICAS_OUT` escolhe o diretório da evidência, que não pode existir: `resultado.log`, hashes do produto, IDs dos
  contêineres auxiliares, `resumo.json` e `saida.json`, legíveis só pelo dono. Os logs das réplicas e do PostgreSQL são
  lidos e conferidos em memória e **não são gravados**.
- Saída 0: requisitos atendidos **e** `resumo.json` desta rodada, com o mesmo manifesto, imagem e PostgreSQL, sem
  `FAIL` nem `INVALID`, com o percurso inteiro na ordem e exatamente os casos `I1`, `I2`, `I4`, `T1` a `T7` (com
  `T4a`, `T5b`, `T5k`, `T5t`, `T5t-GET` e `T5t-POST`), `SEG` e `FIM`, cada um com `PASS`. Saída 1: há `FAIL`, `INVALID`, interrupção, prazo, limpeza não
  verificada, saída perdida ou resumo ausente ou discordante. Saída 2: pré-condição ausente.
- Prazos: 900 s para a jornada, 180 s próprios para o fechamento e 1140 s no grupo de processos; no `TERM` do grupo, o
  fechamento tem os 180 s antes do `KILL`. Fechamento fora do prazo reprova e preserva o que faltar.
- Contêineres, rede e volume levam o rótulo `idp.replicas=<rodada>`, com 128 bits
  aleatórios. O volume tem nome gerado pelo Docker e um segundo rótulo exclusivo; rede e volume são conferidos antes
  do primeiro uso e a rede é anexada pelo ID. Recursos só são consultados pelo rótulo. Nada de outros projetos é
  listado, comparado ou repassado em mensagem de erro.
- Só o Python age sobre recursos, e apenas sobre o que criou: contêiner e rede pelo ID completo devolvido na criação
  (rede também conferida) e volume pelo nome gerado e nonce conferidos, sempre reconfirmando o rótulo antes da ação,
  também em erro e Ctrl-C. Nenhum `rm` de contêiner leva `-v`. O shell não remove nada: se o Python morrer ou não
  terminar a limpeza, contêineres (inclusive pausados), rede e volume ficam e a rodada reprova.
- A limpeza só é dada como feita se as três consultas pelo rótulo responderem vazias **e** cada identidade devolvida
  na criação (contêiner, rede, volume, auxiliar) responder ausente. Consulta que falha, rótulo trocado, log vazio ou
  não lido reprovam; a réplica ou o banco sem a evidência lida ficam preservados. Falha ao gravar `saida.json` também
  reprova.
- Cada contêiner auxiliar (CLI, provisionamento por TTY, leitura do produto) grava o ID com `--cidfile` e precisa ficar
  ausente por esse ID, também se interrompido.
- A cada partida ou reinício a porta é relida: contêiner desta rodada, imagem e rede efetivas, `docker port` com saída
  zero e uma única porta `127.0.0.1` igual à do `inspect`, mesma `StartedAt` e PID antes e depois, sem repetir a porta
  de outra réplica viva. Sem isso, nada é enviado. No PostgreSQL, o volume da rodada tem de ser a única montagem,
  gravável, no diretório de dados.

## Identidade da aplicação

Cada execução grava `regressao-clojure.sha256` em uma pasta própria sob `.local/replicas/`, salvo quando `REPLICAS_OUT` indica outro destino. O manifesto cobre a aplicação, os guias e os arquivos da regressão. As execuções anteriores ficam de fora.

Para registrar uma referência antes de alterar os arquivos, guarde o ID da imagem e o hash do manifesto na árvore de origem. É possível obter o hash sem executar a jornada.

```sh
(set -o pipefail && bash scripts/manifesto.sh | shasum -a 256)
```

Para exigir a mesma base, informe os IDs completos em `IMAGEM` e `IMAGEM_DA_BASE` e o hash guardado em `HASH_DA_BASE`. Se o manifesto, os fontes ou a imagem divergirem, o roteiro recusa o ensaio. Sem as duas variáveis de base, o roteiro registra a execução sem afirmar que ela reproduziu a referência.

```sh
REPLICAS_IMAGE="$IMAGEM" REPLICAS_BASE_IMAGE="$IMAGEM_DA_BASE" \
REPLICAS_BASE_MANIFEST="$HASH_DA_BASE" bash scripts/replicas-check.sh
```

## Ambiente do ensaio

- Web com 1 CPU, 512 MiB, raiz somente leitura e `/tmp` `noexec`. PostgreSQL com 1 CPU e 512 MiB. Portas só em
  `127.0.0.1`, escolhidas pelo Docker.

A origem lógica é `http://idp.replicas.test:8080`. O cliente mantém URL, `Host`, `Origin` e cookies e alterna só o
destino TCP, como `curl --connect-to`, com uma conexão nova por requisição. Nenhum POST é repetido.

| Arquivo | Papel |
| --- | --- |
| `scripts/manifesto.sh` | gera em ordem estável os hashes das entradas da aplicação, guias e testes |
| `scripts/replicas-check.sh` | pré-condições, identidade com a base, prazo, limpeza verificada |
| `test/http/lab.py` | contêineres, navegador em memória, atribuição por correlação, barreiras `psql` |
| `test/http/replicas.py` | controle negativo e T1 a T7 |
| `test/http/idle_timeout.py` | variante do T5 com prazo de ociosidade, em banco próprio |
| `test/e2e/deadline.pl`, `test/e2e/pty_cli.py` | prazo do grupo de processos e senha por TTY |

### Resíduo

Resíduo sem prova de que a rodada o criou deve ser **preservado e comunicado** a quem responde pela máquina, com o
identificador da rodada e o `resultado.log`. **O rótulo isolado não autoriza remoção manual**: outro processo pode
criar recurso com o mesmo rótulo. Enquanto ficar, o resíduo pode consumir memória, CPU e porta local.

## Como ler o resultado

`PASS`/`FAIL` são requisitos funcionais. `OBS` caracteriza o comportamento em falha, **sem veredito**. `INVALID`
indica que a condição do caso não foi obtida (barreira não observada, 503 na disputa pela última vaga) e reprova a
rodada. Ausência de resposta, indisponibilidade e falha de preparo nunca contam como recusa nem como êxito.

## Requisitos funcionais cobertos

| ID | O que é verificado |
| --- | --- |
| I1 | um só cabeçalho `x-correlation-id` UUID; no log da réplica esperada, um só `http_request` de `poc-idp.http` com o campo `correlation` exato e o status da resposta; nenhuma menção nas outras; ID, `StartedAt` e `State.Pid` distintos; conexões com `ApplicationName`, IP do contêiner e `backend_start` posterior à partida |
| I2 | controle negativo: com `r2` numa cópia do banco, as mesmas sondas detectam falsa continuidade, tentativas não compartilhadas e falsa revogação (logout, suspensão, mandato), com controle positivo nas duas antes da divergência |
| T1 | formulário numa réplica, login na outra, sessão na primeira, nos dois sentidos, com e-mail e realm na página; cookies; CSRF de outro navegador e `Origin` errada 403 sem tentativa nem sessão; token, senha e formulário recusados entre realms |
| T2 | logout, suspensão e reativação delegadas entre réplicas; token antigo não volta; segunda sessão, sem uso durante a suspensão, também não volta (cada destino recebe o cookie original intacto); ID do evento, correlação, ação, autor, alvo e efeito conferidos na linha persistida, com `sessions_revoked` igual à queda medida (2 a 0 na suspensão, zero na reativação); vizinha de A e homônima de B seguem; sessão de A recusada na API de B; mandato retirado 401 na sessão antiga e 403 após novo login |
| T3, I4 | quatro erradas alternadas, quinta correta 303, sexta correta 401; bloqueio e contador sobrevivem ao reinício das duas; janela vencida por `UPDATE`; disputa pela última vaga com um 303, um 401, uma sessão e contador 6 |
| T4a | login que espera a trava do realm enquanto o operador suspende e reativa: 401, a recusa da senha errada, sem cookie, sem sessão, nas duas; a espera advisory é pelo PID do operador (`pg_blocking_pids`) |
| T5, T5b, T5k | B não é afetada por `r1` congelado; A volta após retomar; após SIGKILL (com requisição em curso ou já congelado) A volta e as conexões somem |
| T5t | leitura e login interrompidos (um só POST): 503 genérico e `no-store`, sem cookie; um só cabeçalho de correlação UUID; no log da réplica certa exatamente um `database_failure`/`database-unavailable` e um `http_request` 503 com essa correlação, nada mais e nada na outra; o backend é o único preso pela barreira (`pg_blocking_pids`, papel, aplicação, IP, início); sem efeito parcial, uma tentativa no login, backend fora do pool e 200 em seguida, em PID distinto (não se afirma que a conexão seja nova); depois da ociosidade, cada aplicação sonda no próprio pool |
| T6 | durante o SIGTERM de `r1`, `r2` segue pronta e aceita a sessão; `r1` novo aceita a válida e recusa a revogada; banco parado dá 503 nas duas sem entregar sessão e volta sem reiniciar o processo |
| T7 | com a trava de A retida: nenhum 200 de A antes da liberação, todo 200 com a identidade própria, pool nunca acima de 4, recuperação após liberar |
| SEG | senhas, tokens e CSRF ausentes dos logs de web e do PostgreSQL, conferido antes de sanitizar |

## O que considerar na operação

- `ready` não serve para retirar réplica congelada. Precisa de outra checagem (`live` com prazo falha nela), e matar
  o contêiner libera a trava.
- Prazo de ociosidade é decisão de configuração do DBA. Se adotado: aplicar só ao par login web e banco, renovar os
  pools, conferir dentro do pool e recuar com `RESET` se o valor era herdado.
- Quem distribui tráfego não deve repetir POST em 503 nem em 500: o login já pode ter consumido tentativa.
- Um backend encerrado por prazo aparece como 503 `database-unavailable`; alerta por 500 não o vê mais.

## Limites

- O `PASS` do T7 cobre identidade e recuperação; não garante a disponibilidade de B com o pool esgotado.
- Um host (Docker Desktop, `linux/arm64`), portas em loopback, sem balanceador, PgBouncer, cluster ou `amd64`.
- Sem TLS entre web e banco (o `ops-check.sh` cobre `verify-full`) e sem navegador: o jar respeita `Path` e
  `Max-Age=0`, mas não exercita CSP, `SameSite` nem `Secure`.
- `docker pause` congela processos, mas o kernel continua respondendo TCP. Não representa queda de host nem
  partição de rede, em que os prazos de TCP também entram.
- A trava externa do T7 é artificial. O ensaio mostra o mecanismo, não a frequência sob carga real.
- O T6 não repete a prova de drenagem do `ops-check.sh`: a requisição retida aqui não envia o corpo.
- A sonda do T5t só vê conexões que escrevem em `realm_sessions`, e só existe na cópia da variante. Conexões ociosas
  são observadas por PID em `pg_stat_activity`.
