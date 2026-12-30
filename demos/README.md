# Demos locais do IdP

As cinco demos compartilham configuração e transporte em TypeScript. Web e SSO usam o mesmo código com registros separados. O login usa `oauth4webapi`, a validação de JWT usa `jose` e as APIs próprias usam a SDK gerada pelo [modelo Smithy](../contracts/list-realm-users.smithy). Tudo roda localmente. Use apenas identidades sintéticas.

## Jornada reproduzível

Na raiz, prepare a [geração offline da SDK](../docs/aptidao-clojure.md#verificação-do-contrato-smithy) com uma referência aprovada. Use o JDK 21, Node 24.22 ou compatível, npm, OpenSSL com suporte a `-addext` e o PostgreSQL descartável da integração. Prepare e compile o [modificador de loopback](../contracts/prova-http/README.md#modificador-de-loopback), com `L` apontando para a pasta absoluta que contém `classes/` e `deps.edn`.

Se a geração usou o nome `demo`, execute:

```sh
(
  cd demos &&
  npm ci --ignore-scripts &&
  npm install --ignore-scripts --no-save ../.local/generated/npm/aptidao-demo-n1/poc-idp-admin-client-0.0.0.tgz &&
  npm run check && npm test
) && L="$L" bash demos/smoke.sh
```

A instalação das dependências requer registro npm acessível ou cache preenchido. O pacote da SDK vem da geração local e precisa ser reinstalado após `npm ci`. Nenhum pacote é publicado.

O roteiro cria um certificado temporário, passa a confiança somente ao processo Node e inicia Jetty e as demos nas portas de loopback 18443 a 18446. O teste de integração cria o realm, as chaves, as contas, os dois clientes, a identidade de serviço e os recursos. As entradas sintéticas chegam ao processo das demos por stdin. Não é necessário configurar uma conta pessoal ou importar certificados no sistema.

| Etapa | Evidência de sucesso |
| --- | --- |
| Administração humana | A sessão com mandato lista os usuários do realm pela SDK |
| Gestão de serviço | Repetir a renomeação mantém o resultado. Um token sem permissão de leitura de usuários recebe 403 tipado com correlação |
| Convites e acessos | Repetir o convite mantém o ID. Reenviar substitui o anterior. Cancelar, conceder, paginar, retirar e ler eventos funcionam com o segundo conjunto de escopos. A mesma leitura confere, pela correlação, ação, autor, serviço e alvo do create simulado como linha antiga, da rotação pela CLI e da concessão pelo serviço |
| Web | Um login com PKCE e nonce termina com o mesmo sujeito no ID token e em UserInfo |
| SSO | Recusar o consentimento preserva a ausência de sessão local. Ao aceitar em nova tentativa, a segunda aplicação entra sem nova senha |
| API | O cliente confidencial gira o refresh token e acessa o perfil. A saída na Web, confirmada no IdP, faz a consulta online da segunda aplicação retornar 401 |

O roteiro encerra os servidores ao terminar e não envia e-mail. Ele acompanha redirects e formulários por HTTP sobre TLS. Não simula as políticas completas de um navegador nem a configuração do proxy de implantação. Os processos locais são mutuamente confiáveis. Portas diferentes no mesmo host compartilham cookies. As demos usam nomes diferentes e o IdP fica em outro host. Não use portas como fronteira de confiança entre aplicações independentes.

## Uso separado

### Prova OIDC opt-in por perfil

`npm run oidc -- idp` e `npm run oidc -- keycloak` fazem discovery HTTPS e sondam pedidos de autorização sem completar
o formulário. Cada perfil usa somente suas próprias variáveis: `OIDC_IDP_*` ou `OIDC_KEYCLOAK_*` (`ISSUER`,
`CLIENT_ID`, `REDIRECT_URI` e `RESOURCE`). Emissor, recurso e retorno precisam ser HTTPS em loopback, com porta
explícita. A saída contém apenas o caso, o resultado e um código de protocolo sanitizado; não imprime valores da
configuração nem corpos. A sessão opcional de `prompt=none` chega pelo stdin da sonda, nunca por variável de ambiente.

O perfil `idp` também roda no `smoke.sh`, com cliente sintético separado. O perfil `keycloak` fica pronto para apontar
às configurações locais quando um executável e realm descartáveis estiverem disponíveis. Não há automação de formulário.
Login interativo, SSO separado, UserInfo e logout aparecem como não medidos na sonda; a jornada de smoke mede esses
fluxos no IdP local. A extensão de medição é opt-in por `OIDC_PROBE=1`; a jornada normal continua independente dela.
Ela mede também `prompt=none` com a sessão existente e registra apenas a presença dos claims
`auth_time`, `acr` e `amr` no ID token validado. O token `client_credentials` vem da credencial de serviço e usa a
audiência de gestão, separada do cliente OIDC. Cada variação de autorização gera state, nonce, verifier e challenge
novos; os controles `prompt`, `max_age` e `acr_values` partem do mesmo pedido válido.

Para executar a prova focal junto do smoke, passe a flag no comando (o script não a define por conta própria):

```sh
OIDC_PROBE=1 L="$L" bash demos/smoke.sh
```

Em `demos/`, configure `IDP_ORIGIN` como a origem HTTPS canônica, sem barra final, e `REALM` como UUID. O emissor será `<IDP_ORIGIN>/realms/<REALM>`. Use `NODE_EXTRA_CA_CERTS` com a CA de teste se necessário. Preserve a verificação TLS. Os arquivos de segredo e sessão devem pertencer ao usuário e ser privados. Dê a cada processo só os arquivos de que precisa.

| Comando | Entradas adicionais |
| --- | --- |
| `npm run admin` | `SESSION_FILE` com o valor da sessão de um administrador do realm. Aceita `SEARCH`, `LIMIT` e `OFFSET` |
| `npm run m2m -- get users` | `APPLICATION`, `SERVICE`, `SECRET_FILE` e `SCOPE='app:read users:read'` para um [serviço delegado](../docs/gestao-servico.md) |
| `npm run api` | `API_ORIGIN`, `VALIDATION=online`, `RESOURCE_ID` e `RESOURCE_SECRET_FILE` da API. Com `VALIDATION=offline`, omita a credencial de introspecção |
| `npm run web` | `WEB_CLIENT` público, sem segredo |
| `npm run sso` | `SSO_CLIENT` confidencial e `SSO_SECRET_FILE` |

Para os três servidores, informe `TLS_CERT` e `TLS_KEY`. Use origens HTTPS com porta explícita em `localhost` ou `127.0.0.1`. Nas duas aplicações, informe `WEB_ORIGIN`, `SSO_ORIGIN` e `API_ORIGIN`. Cada URI de retorno cadastrada é a origem exata da aplicação seguida de `/callback`. O navegador precisa confiar nos certificados.

Conceda ao titular acesso às duas aplicações. Para cada cliente, vincule o recurso [UserInfo](../docs/oauth-userinfo.md) com `userinfo:read` e a API de audiência igual a `API_ORIGIN` com `demo:read`. Habilite [renovação](../docs/oauth-renovacao.md) apenas no vínculo do confidencial com a API. Configure as chaves de assinatura do realm e a [chave de logout](../docs/oauth-logout.md) no IdP.

Cada botão inicia uma autorização para um único destinatário e substitui a sessão local anterior. A demo mantém tokens no servidor e entrega ao navegador só um identificador opaco. Sua sessão em memória dura no máximo 300 segundos e se perde ao reiniciar. A saída na aplicação remove essa sessão antes de abrir a confirmação do IdP. As demais aplicações conservam suas sessões locais. Em modo offline, a API pode continuar aceitando um JWT válido até a expiração. O modo online consulta a introspecção por operação e devolve 503 se não conseguir decidir.

O exemplo M2M aceita as leituras `get`, `users`, `invitations` e `events`. Para cada escrita, use um UUID `REQUEST_ID` por intenção. Use `APP_NAME` para `rename`, `USER_ID` para `grant`, `revoke` ou `invite` e `INVITATION` para `cancel` ou `resend`. Solicite apenas os escopos das operações permitidas. O processo reaproveita o token por conjunto de escopos e pede outro perto do vencimento. Não há repetição automática de escritas.

### RenameRealm

`rename.ts` lê um único objeto JSON UTF-8 de stdin até EOF; cada tentativa é um processo Node separado e as chamadas são seriais. O comando gerado contém a operação e o cabeçalho CSRF, mas não contém cookies. O transporte confiável valida a origem local, o destino e o método e insere os cookies de sessão e CSRF master e `Origin` antes do envio. A entrada usa a origem `https://127.0.0.1:18443` e os modos `ok`, `forbidden` ou `lost`; detalhes de validação do contrato estão em `contracts/CONVENCOES.md`.

A saída é um resumo seguro: correlação validada para `ok` e `forbidden`, ou `lost`; esse resumo corresponde à chegada e à trilha por ator, alvo, resultado, alteração e correlação. No modo `lost`, o cliente espera uma resposta HTTPS 200, descarta o corpo e injeta localmente uma falha de transporte; a perda é simulada somente no cliente e não representa queda real de rede. A escrita não é repetida automaticamente. Erros inesperados falham sem imprimir resposta bruta, erro ou credenciais.
