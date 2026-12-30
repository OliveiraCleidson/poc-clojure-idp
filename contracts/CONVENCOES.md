# Convenções das APIs próprias

## Operação e formato

`ListRealmUsers` é a operação administrativa própria `GET /realms/{realm}/admin/users`. O chamador fornece o realm como UUID canônico em minúsculas. O modelo o representa como `String`. A SDK não garante normalização automática, e essa convenção não afirma que o servidor rejeita outras caixas. `q` é opcional, escalar e limitado a 254 caracteres antes de o servidor remover espaços externos e normalizar caixa. A busca inclui somente contas comuns do realm. `limit` e `offset` são parâmetros escalares decimais de um a nove dígitos. Valores repetidos, não numéricos ou não escalares são inválidos. `limit` deve ser positivo, usa 20 por padrão e tem teto efetivo 100. `offset` aceita zero e usa 0 por padrão.

A resposta traz `users`, `total`, `limit` e `offset`. Cada usuário traz exatamente `id`, `email`, `active` e `created_at`. `created_at` é texto ISO_INSTANT e preserva frações, por exemplo `.123600Z`. `total` é a contagem filtrada, mesmo quando a página está vazia. O deslocamento descreve páginas sucessivas, mas um GET idempotente não garante que elas representem uma fotografia imutável se os dados mudarem entre chamadas.

O contrato formal está em [`list-realm-users.smithy`](list-realm-users.smithy). A projeção OpenAPI usa restJson1 no ensaio, configurado por [`tooling/protocolo-restjson1.smithy`](tooling/protocolo-restjson1.smithy) e [`tooling/smithy-build.json`](tooling/smithy-build.json). Isso serve à projeção e à geração TypeScript. Não demonstra equivalência com o formato HTTP observado, que mantém `error.code` dentro de `error` e pode enviar `x-correlation-id` como cabeçalho opcional.

## Erros, correlação e sessão

Os erros JSON de domínio usam `{ "error": { "code": "..." } }`: 400 `invalid_request`, 401 `unauthenticated`, 403 `forbidden` e 404 `not_found`. Em `ListRealmUsers`, 401 significa sessão humana ausente ou inválida e 403 significa sessão válida sem mandato administrativo. Na gestão delegada, 401 significa Bearer ausente, inválido, expirado ou revogado, ou serviço ou realm que deixou de estar ativo. O 403 significa token válido sem o escopo da operação ou de outra aplicação. `protected_by_operator` é de escrita e não pertence à lista. Correlação, quando presente, é o cabeçalho `x-correlation-id`, não um campo JSON.

Há dois casos distintos de HTTP 400. Paginação inválida na lista retorna JSON `invalid_request`. Já um formulário com charset não suportado, que o middleware não consegue ler, recebe corpo em texto simples. O exemplo específico desse segundo caso foi conferido no handler Ring em memória, com resposta antes da consulta do realm. O exemplo de 503 textual foi conferido da mesma forma, com falha de conexão simulada na primeira consulta ao realm. Os dois exemplos conferidos trazem correlação e não trazem `error.code`. Foi uma verificação pontual, fora da suíte, que não vale para outras falhas de parsing ou de banco, para o Jetty, para a SDK nem para uma indisponibilidade real. 503 textual, 500 HTML e respostas não JSON não são códigos de erro de domínio conhecidos.

A sessão humana do realm é necessária e vem de fora do modelo e dos exemplos. No ensaio, o cookie só é inserido depois de validar protocolo, host, porta, método e realm de destino. A guarda confia no vínculo declarado da sessão com o realm. Não registre cookie, segredo, corpo de resposta nem valores de conta em logs. A prova HTTP evita imprimir a resposta bruta e separa erros de transporte de respostas HTTP.

## Projeção e limites do cliente

O serviço inclui `ListRealmUsers` com sessão humana e as [operações de gestão delegada](../docs/gestao-servico.md) com token de serviço. A lista humana contém somente contas comuns do realm. Administradores ficam fora do detalhe, da busca, da página e do total. A gestão de aplicação inclui qualquer conta vinculada à aplicação, mesmo administradora, mas não expõe nem altera seu mandato. A [jornada das demos](../demos/README.md) exercita ambas as formas de autenticação. O ensaio HTTP observou 17 cenários, com uma tentativa por caso. Isso limita a afirmação ao ensaio feito e não estabelece política geral de repetição. O GET é idempotente, mas a repetição pode retornar dados diferentes se a lista mudar.

O IdP identifica o tipo no cabeçalho `x-amzn-errortype` das respostas JSON administrativas. A prova de `ListRealmUsers` exige as classes Smithy `InvalidRequest`, `Unauthenticated` e `Forbidden`, preservando status, `error.code` e correlação. Não se deve inferir `error.code` apenas pelo status nem expor a resposta bruta em diagnóstico. Falha de transporte é distinta de resposta HTTP. A prova HTTP não exercitou 404 nem respostas não JSON, portanto esses comportamentos não são caracterizados por ela.

Na projeção TypeScript, `total`, `limit` e `offset` são números JavaScript. `Number` representa inteiros com precisão exata até `2^53 - 1`. Acima disso, um consumidor precisa de representação e conversão explícitas para não arredondar contagens. O tipo Smithy `Long` por si só não elimina esse limite do runtime JavaScript.

Mudanças de compatibilidade devem ser avaliadas contra uma versão aprovada do modelo e os consumidores da operação. Remover ou renomear operação e campos, tornar entrada opcional obrigatória ou alterar os formatos HTTP requer revisão explícita. Acrescentar um campo opcional não garante compatibilidade para todo cliente ou projeção. Compare modelos versionados e confirme os exemplos HTTP antes de aceitar a mudança. O guia de ferramentas descreve a projeção e a geração em [`tooling/README.md`](tooling/README.md). A prova HTTP e seus limites estão em [`prova-http/README.md`](prova-http/README.md).

OAuth/OIDC padrão pode ser atendido por biblioteca estabelecida. Não há cliente de login OAuth/OIDC gerado neste recorte.

## Python

A avaliação de Python é condicional e genérica. Não há consumidor Python concreto no recorte, e nenhum gerador Python foi executado, instalado ou prometido. Uma decisão futura muda se surgir cliente genérico com necessidade desta operação própria, requisito de protocolo, dependências compatíveis com a sessão externa e uma prova dos campos e das recusas sem expor credenciais.

## Contrato RenameRealm

`RenameRealm` define `POST /realms/{masterRealmId}/installation/realms/{targetRealmId}/rename` em `RealmAdminService`. `masterRealmId` é o realm master que autentica a sessão. O contrato dos UUIDs dos labels, do corpo JSON e do nome está descrito na operação Smithy; o nome não pode ser vazio nem composto somente por espaços. A resposta contém `changed` e, quando disponível, a correlação vem no cabeçalho `x-correlation-id`.

A sessão forte exige confirmação da credencial atual do titular na própria sessão, mandato e fatores vigentes no realm master e acesso atual e exato do titular à tupla registrada do console. Acesso isolado, delegado ou de serviço não autoriza. O cookie da sessão é externo ao comando gerado: somente o transporte confiável desta operação o insere, junto do cookie CSRF master, `X-CSRF-Token` e `Origin`, depois de validar destino, TLS e método. A guarda valida sessão e correspondência CSRF/origem. A chamada usa `maxAttempts=1`, recusa redirects e não é repetida automaticamente após resposta perdida.

Os erros JSON são 400 `invalid_request` para IDs, corpo ou nome inválidos; 401 `unauthenticated` para sessão inválida ou vencida; 403 `request_rejected` para recusa estrutural da guarda ou `forbidden` sem autoridade, independentemente da existência do alvo; 404 `not_found` para alvo ausente somente após autorização; e 503 `unavailable`. Texto livre, corpo não JSON e falha de transporte não são convertidos em erro de domínio conhecido. Depois de resposta perdida, o chamador verifica o estado e o operador pode conferir a trilha por ator, alvo, intervalo e correlação, se disponível; o resultado pode permanecer inconclusivo e o nome não prova autoria. Nome idêntico retorna `changed=false` sem reescrita, com tentativa auditada e correlação.
