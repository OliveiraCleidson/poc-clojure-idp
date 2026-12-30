# Mandato da instalação

O mandato identifica uma instalação por UUID imutável, sem relação com nome do realm, primeira conta ou acesso a uma aplicação. O console usa aplicação dedicada, client cadastrado e callback exato. A gestão dessa aplicação não deve ser delegada a serviços da V026.

Antes de inicializar, o operador prepara um realm dedicado, a aplicação, o client, a callback HTTPS e um vínculo vigente entre conta ativa e aplicação. A conta não pode ter mandato de administrador local. Esses cadastros não criam autoridade de instalação.

Os comandos administrativos usam conexão autenticada como membro de `idp_operator` e exigem que o papel efetivo também tenha `USAGE`:

```sh
clojure -M -m poc-idp.cli master initialize <realm-uuid> <console-app-uuid> <client-uuid> <callback-exato> <user-uuid>
clojure -M -m poc-idp.cli master revoke <master-uuid>
clojure -M -m poc-idp.cli master recover <master-uuid> <user-uuid>
```

A migração verifica realm e conta ativos, ausência de mandato local, vínculo efetivo, client disponível e correspondência exata de realm, aplicação, client e callback. `initialize` cria o único master e invalida as sessões e a geração de autenticação do titular. `revoke` retira o titular. `recover` só aceita conta ativa do mesmo realm com vínculo vigente e sem mandato local. Ambas revalidam sob as travas da instalação e do realm. A política implementada recusa uma recuperação quando a retirada do vínculo obtém primeiro a trava do realm.

As transições registram ator SQL, conexão, alvo, resultado, correlação e horário em `idp_installation.events`. A função administrativa exige `READ COMMITTED`, vínculo da conexão com `idp_operator` e `USAGE` efetivo do papel. O operador mantém consulta ao titular. A administração delegada deve ocultá-lo na pesquisa, total, página e detalhe, e trata ações delegadas sobre ele como conta ausente. A recusa não altera `user_admin_events`.

O DBA cria `idp_installation` no bootstrap antes da primeira migração, com dono `idp_migrator` e sem concessão a `PUBLIC`. A V028 verifica dono, ACL e propriedade de objetos antes de instalar funções. O migrador não recebe `CREATE` no banco. O runtime configurado recebe apenas `USAGE` no schema e execução do predicado booleano de titularidade. Ele não recebe leitura das tabelas de mandato ou auditoria, callback, nem poder de transição. A função de transição fica disponível ao operador SQL.

Antes de inicializar a master, retire da composição de runtime qualquer leitor antigo que consulte diretamente `realm_users` para listar ou detalhar contas sem aplicar o predicado de titularidade. A migração protege a delegação usada por `managed-accounts` e `account_write`, mas não consegue neutralizar uma leitura direta existente fora desses caminhos. O operador SQL conserva a consulta administrativa prevista.

## Verificação e composição

O runner contém `--installation-admin-tests` e também inclui a suíte na lista integral; ela exige PostgreSQL descartável. A suíte verifica a autoridade para o mandato, a ocultação do titular na administração delegada, que grant repetido não promove, a preservação da conta de controle, a invalidação de sessões, a retirada de acesso que vence a recuperação concorrente e a reaplicação com master populado. Sobre a [política de login forte](politica-login-forte.md), verifica que o titular sem fator não abre sessão por senha nem permite endurecer, que ele pode se inscrever depois do mandato e entrar com segundo fator, que as políticas de realm e master se somam e que a perda da resposta depois do commit fica como resultado desconhecido, com um único evento.

Limites da suíte: a corrida cobre uma só ordem, a perda da resposta é simulada no próprio processo, sem queda de rede, e não há rota HTTP de mandato a exercitar. A cobertura relacionada à V026 verifica apenas que cadastro ou grant não promovem uma conta sem inicialização explícita; não chama uma rota V026.

O teste de fronteira de grants mantém `idp_runtime` como papel preexistente do cluster. Ele verifica que o predicado V028 acompanha o login configurado e deixa o papel fixo sem acesso ao predicado, mas não prova que todos os grants legados do cluster permitem remover esse papel.

O catálogo aplica V026 a V033 em ordem: a V027 antes da V028 e a V029 depois dela. A V029 instala o esquema do fator e a V032 passa a exigir sessão forte do titular vigente do mandato. A V033 serializa criações de realm com a inicialização da master e amplia a política de login ao escopo installation. As transições do mandato não exigem que o alvo já tenha fator: o operador autoriza a primeira inscrição do titular depois delas. Não há rota HTTP de mandato nesta implementação.
