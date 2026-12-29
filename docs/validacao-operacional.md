# Validação operacional local

Use dados sintéticos e um banco descartável. Execute os comandos na raiz do projeto.

## Como executar

```sh
clojure -M:lint --lint src test
clojure -M:fmt check src test
clojure -M:test
clojure -M:test-integration
bash test/e2e/run-local.sh
test/e2e/run-image-local.sh
# Defina IMAGEM com o ID completo retornado pela construção local.
OPS_IMAGE="${IMAGEM:?Informe o ID da imagem local}" bash scripts/ops-check.sh
```

Para corrigir formatação: `clojure -M:fmt fix src test`. O E2E não chama as suítes Clojure, nem elas o E2E. `run-local.sh` exige `initdb`, `pg_ctl`, `psql`, `clojure`, `node`, `npm`, `python3`, `perl` e Chrome (ou `CHROMIUM_PATH`); cria banco e `node_modules` em temporário próprio e não usa Docker nem os `IDP_*_DATABASE_*` do chamador.

## O que a drenagem prova

- **Caso curto:** requisição observada em espera no PostgreSQL e liberada antes do `lock_timeout` de 2 s; 303 e sessão utilizável na instância seguinte.
- **Caso longo:** barreira fora do SQL. O corpo é retido após `100 Continue` e enviado byte a byte. O controle sem `SIGTERM` retém 8 s e conclui com 303; com `SIGTERM`, a requisição cai só depois de 4,5 s, sem sessão, com `server_drain_deadline` no log.
- **Limite:** o caso longo prova o prazo do Jetty sobre uma requisição ainda lendo o corpo, não o abandono de uma requisição presa no SQL por mais de 5 s.

## Limites do ensaio

A jornada com uma instância verifica a imagem local. O [roteiro de réplicas](replicas-validacao.md) cobre a continuidade de sessão entre processos. Ainda é preciso verificar o ambiente de destino, os certificados, o roteamento, a capacidade e a recuperação do banco separadamente.

Guarde relatórios sanitizados em `.local/`. O diretório temporário preservado por `OPS_KEEP=1` contém credenciais sintéticas.
