# Validação operacional local

Prefira dados sintéticos e um banco descartável nos ensaios locais. Os comandos abaixo são roteiros independentes, não etapas de rollout nem tarefas para executar em conjunto.

## Como executar

Na raiz do projeto, os comandos locais são:

```sh
clojure -M:lint --lint src test
clojure -M:fmt check src test
clojure -M:test
clojure -M:test-integration
bash test/e2e/run-local.sh
test/e2e/run-image-local.sh
OPS_IMAGE="${IMAGEM:?Informe o ID da imagem local}" bash scripts/ops-check.sh
```

Para corrigir formatação, use `clojure -M:fmt fix src test`. O E2E não chama as suítes Clojure, nem elas o E2E. `run-local.sh` faz `npm ci`, cria banco e `node_modules` em temporário próprio, não usa Docker, e precisa de `initdb`, `pg_ctl`, `psql`, Clojure, Node, npm, Python 3, Perl e Chrome (ou `CHROMIUM_PATH`). Ele filtra algumas variáveis de banco comuns, mas não todas as configurações e chaves opcionais. Faça o ensaio em ambiente limpo, sem variáveis `IDP_*` herdadas. O perfil básico sem MFA usa apenas dados sintéticos compatíveis. Se houver fatores inscritos, preserve o verificador e a chave MFA originais, inclusive ao ensaiar outro perfil, para não bloquear as contas existentes.

`run-image-local.sh` reconstrói e etiqueta `linux/arm64`, usa por padrão `postgres:17.6-alpine` e testa outro fluxo. `ops-check.sh` recebe uma imagem local por ID. Pode obter uma imagem PostgreSQL por tag, usa rede Docker comum e imprime `INFO` se produto e árvore divergirem. O `BINDING` não inclui o bootstrap, e essa divergência não reprova o script. Só atribua o resultado a uma revisão quando a origem da imagem coincidir com as fontes da revisão e quando a identidade da imagem e os arquivos `api-bootstrap.sql` e `grants.sql`, incluindo suas adaptações, estiverem registrados.

## Sequência de mudança V036

1. Registre a revisão do produto, o ID imutável da imagem e a plataforma realmente ensaiada. Sem ensaio correspondente, registre a pendência e não transfira resultado entre imagens ou plataformas.
2. Use PostgreSQL 16 ou posterior, o primário de escrita, `READ COMMITTED` e TLS `verify-full` com CA e hostname válidos. Confira e planeje os papéis e logins. Mantenha `idp.runtime_login` coerente no bootstrap, na conexão de migração e na matriz da mesma revisão. Veja [papéis e configuração](../README.md#configuração-e-papéis) e [mandato](mandato-instalacao.md#implantação).
3. Ensaie a leitura e restauração de backup compatível antes de mudanças e preserve chaves de assinatura e, se houver MFA, o pool do verificador e a chave original. Coordene a parada de todos os escritores — web, CLI e emissores — antes de mudar o banco. Depois de parados, fixe o ponto final de recuperação com todas as escritas até a parada, especialmente revogações e suspensões. Se uma instalação existente precisar de mudança efetiva de papel ou login, faça-a depois dessa parada e desse ponto de recuperação, antes do bootstrap.
4. Planeje uma réplica com indisponibilidade na troca. Mantenha a versão antiga parada durante a mudança e não sobreponha binários.
5. Com os escritores parados e os papéis preparados, o DBA aplica `test/fixtures/api-bootstrap.sql` da mesma revisão antes de `migrate`. Essa etapa faz parte da sequência V036 também em banco existente; a V006 recusa quando faltam pré-requisitos, mas a ausência de reaplicação em banco já preparado não implica falha detectável.
6. Execute `migrate` uma vez, serialmente, com o papel próprio de migração. Avance até V036 e exija também a fronteira final V006.
7. Só após sucesso, o DBA aplica `test/fixtures/grants.sql` da revisão, adaptado ao banco, papéis e login. A fixture tem cinco `CONNECT` para nome fixo de banco e troca o dono de `public`; não a aplique cegamente.
8. Exija sucesso das três etapas SQL e confira inventário, donos, memberships, ACLs de tabelas/colunas, funções e sequências antes do tráfego. Confirme `EXECUTE` de `idp_api.consume_oauth_login_attempt_v2(uuid, uuid, bytea, bytea)` para runtime. Na ACL SQL de `idp_api.realm_rename_reauthentication_required(uuid)`, confira que apenas `idp_api_owner` tem `EXECUTE` na lista de concessões. Confirme também a recusa de uma chamada direta pelo runtime. Essa verificação não limita os poderes do DBA. Confira V035/V036 em [política de login forte](politica-login-forte.md#v035-e-transição).
9. Sem liberar tráfego, suba uma instância e confira `live`, `ready` e login, sessão e logout de uma conta sintética controlada. Confira cada operação correspondente às capacidades habilitadas. Só então libere tráfego. Se partida ou prova falhar, mantenha a instância fora do tráfego e preserve banco e chaves.

Se qualquer etapa, partida ou prova falhar, interrompa a entrada de tráfego. Preserve banco e chaves. Retome somente com binário compatível e plano de recuperação previamente ensaiado. Não faça rollback automático de binário ou esquema, preserve as contas suspensas e as revogações, e não presuma que reaplicar `migrate` recupera dados.

## Perfil mínimo HTTP e funcionalidades opcionais

O `ops-check.sh` usa `http://127.0.0.1` no web. As conexões JDBC normais configuradas no ensaio usam `verify-full`. Algumas sondas `psql` usam `sslmode=require`: esse modo não garante a verificação da identidade do servidor que `verify-full` oferece. Esse perfil não demonstra uma origem pública HTTPS. Recursos públicos e opcionais têm pré-requisitos próprios de origem, chaves, pool e papéis.

O logout local de sessão em `ops-check.sh` envia `POST /realms/<realm>/logout`. Isso não é o `end_session_endpoint` OIDC, que exige `IDP_LOGOUT_PROOF_KEY`, origem pública HTTPS e suas próprias provas. Veja [logout iniciado pela aplicação](oauth-logout.md#ligar). Para assinatura e JWKS, configure `IDP_SIGNING_KEYS_DIR` conforme o [guia de chaves](oauth-assinatura.md).

MFA e emissor de asserções exigem origem pública HTTPS e logins exclusivos, distintos entre si e do runtime. O pool MFA usa a URL do runtime; `IDP_MFA_DATABASE_URL` não existe. Se configurada, `IDP_ASSERTION_DATABASE_URL` deve ser igual à do runtime. Veja os [papéis do emissor](gestao-servico.md#emissor-no-banco) e o [guia do segundo fator](segundo-fator.md#pool-do-verificador-implantação-e-recuo). E-mail é opcional e separado. Requisitos SMTP não implicam, por si, `IDP_PUBLIC_ORIGIN` HTTPS. Não declare vazias as variáveis opcionais desligadas. Mantenha-as ausentes.

`live` responde `200` com `{"status":"live"}` sem consultar SQL. `ready` responde `200` com `{"status":"ready"}` quando passa `db/ready?`, ou `503` com `{"status":"draining"}` ou `{"status":"unready"}`. Ele verifica somente as consultas de esquema e privilégios previstas em `db/ready?`; não certifica que todo o esquema até V036 esteja aplicado nem a disponibilidade contínua dos pools opcionais. Esses estados não comprovam origem pública, JWKS, logout OIDC, entrega de e-mail, jornada completa ou capacidade. Um ensaio com perfil básico não valida funcionalidades desligadas. Considere políticas somente depois dos pré-requisitos específicos; este roteiro não ensina sua ativação.

## O que a drenagem prova

- **Caso curto:** uma requisição observada em espera no PostgreSQL é liberada antes do `lock_timeout` de 2 segundos. Retorna 303 e a sessão é utilizável na instância seguinte.
- **Caso longo:** uma barreira fora do SQL retém o corpo após `100 Continue` e o envia byte a byte. Sem `SIGTERM`, a requisição termina em 303 após 8 segundos. Com `SIGTERM`, cai depois de 4,5 segundos, sem sessão, e registra `server_drain_deadline`.
- **Limite:** o caso longo mede o prazo do Jetty enquanto lê o corpo. Não demonstra abandono de uma consulta SQL presa por mais de 5 segundos.

## Limites do ensaio

A verificação antes do tráfego usa somente conta sintética controlada. Jornadas E2E que criam, alteram ou removem dados e reiniciam processos devem usar base descartável, não a etapa de liberação. A jornada de uma instância não é teste de capacidade. A [validação entre réplicas](replicas-validacao.md) verifica continuidade de sessão entre processos no cenário que descreve. Nenhum desses resultados prova capacidade real, configuração de destino ou restauração fora do ensaio compatível.

Guarde evidências sanitizadas em `.local/`, fora do produto e da imagem. O diretório temporário mantido com `OPS_KEEP=1` contém credenciais sintéticas. Trate-o como dado sensível de ensaio e não o confunda com material de produção.
