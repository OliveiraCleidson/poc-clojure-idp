# Comparação OIDC da linha de base 2.1.1

Esta caracterização cobre a linha de base local 2.1.1, anterior à 2.1.6, em `a20bce3` mais as alterações M2 aceitas localmente, incluindo arquivos novos. O conjunto M2 tinha 53 caminhos e impressão digital agregada `3a7462c5b0a9a6a866a92b74fa4181bf7f1b81bd4f5b550715e0ed09506c3e2f`. Não descreve uma revisão posterior.

O código de Keycloak foi consultado somente por leitura na revisão [`ce60841c6147`](https://github.com/keycloak/keycloak/tree/ce60841c6147). A coluna de Keycloak resume hipóteses da leitura estática. Não houve inicialização ou medição dinâmica de Keycloak e uma configuração de realm pode mudar esses resultados.

## Casos e evidência

| Caso | Norma | Regra local | Observação no IdP | Keycloak, leitura estática |
| --- | --- | --- | --- | --- |
| `openid` sem `resource` | Core §3.1.2.1 exige o escopo `openid`. O servidor pode exigir recurso | A autorização exige um `resource` válido e escopo de API | A sonda recebeu `invalid_target`. O destino é validado antes do escopo em [request.clj](../src/poc_idp/oauth/request.clj). Com `resource` explícito e só `openid`, o [teste unitário](../test/poc_idp/oauth_request_test.clj) espera `invalid_scope`, mas a sonda não mediu esse caso | `openid` sozinho é aceito, com os escopos padrão do cliente |
| Ausência só de `nonce` | O nonce é opcional no fluxo de código | Com `openid`, `nonce` é obrigatório | Com recurso, escopo de API e PKCE válidos, a sonda recebeu `invalid_request` | A leitura indica que o nonce não é exigido nesse fluxo |
| `resource` e PKCE | RFC 8707 define o indicador de recurso. RFC 7636 define PKCE. RFC 9700 exige PKCE para cliente público e recomenda para confidencial | Um recurso e PKCE S256 são exigidos | A jornada HTTPS completou autorização S256 para o recurso. Na sonda, o destino não cadastrado recebeu `invalid_target`. Challenge ausente e método `plain` receberam `invalid_request` | Indicadores de recurso dependem da feature experimental. PKCE depende da configuração do cliente ou política, e a leitura indica aceitação de `plain` |
| `prompt=none` sem e com sessão, e `prompt=login` sem sessão | Core §3.1.2.1 proíbe interface com `none`. Interação necessária usa os erros de [§3.1.2.6](https://openid.net/specs/openid-connect-core-1_0.html#AuthError) | Valores preenchidos de `prompt` são recusados | `none` recebeu `invalid_request` tanto sem sessão quanto com a sessão da jornada. `login` sem sessão também recebeu `invalid_request`. São recusas iniciais, não medições de reautenticação ou consentimento | A leitura prevê `login_required` sem sessão para `none`, erro de interação quando há ação pendente e código sem tela quando nada está pendente. `login` reautentica |
| `max_age=0` e `max_age=60` | Core §3.1.2.1 exige reautenticação após o prazo. Zero equivale a `prompt=login`. Core §2 condiciona `auth_time` | `max_age` preenchido é recusado | Ambos receberam `invalid_request` na autorização inicial, sem medir reautenticação | A leitura indica suporte a `max_age` e `auth_time`. Há uma hipótese de limite de mesmo segundo para zero |
| `claims_locales` | Core §15.1 determina que não cause erro | O parâmetro é recusado como controle ainda não suportado | A sonda recebeu `invalid_request` | O efeito não foi confirmado na leitura |
| `acr_values` | Core §15.1 determina que não cause erro. É uma preferência voluntária | O parâmetro é recusado | A sonda recebeu `invalid_request` | A leitura indica tratamento de níveis de `acr`, sem medição de realm |
| `auth_time`, `acr` e `amr` | Core §2 exige `auth_time` em condições específicas. `amr` é opcional | O emissor local não inclui essas claims | A jornada validou dois ID tokens. Nos dois, `auth_time`, `acr` e `amr` estavam ausentes | A emissão depende de escopo e mappers. A leitura encontrou `auth_time` no escopo básico, `acr` ligado a mapper/nível e nenhum mapper `amr` padrão |
| Login | Core §3.1.2.1 define a autorização com interação quando não há autenticação anterior | Sem sessão, apresenta login sintético | A jornada fez login e completou autorização com PKCE | O fluxo de navegador depende da configuração do realm |
| SSO | Core §3.1.2.4 permite uma decisão anterior válida | Sessão IdP pode ser compartilhada entre clientes | A segunda aplicação entrou sem pedir senha novamente | A leitura indica SSO por cookie e política de sessão |
| Consentimento | Core §3.1.2.4 exige decisão antes de liberar dados, por interação ou decisão anterior válida | A tela de consentimento é sempre apresentada | A jornada recusou sem criar sessão na aplicação e depois aprovou outra tentativa | A leitura indica reaproveitamento se o cliente não exigir consentimento |
| UserInfo | Core §5.3 usa Bearer e exige `sub` compatível com o ID token | UserInfo usa recurso e escopo dedicados | A jornada consultou UserInfo e validou a correspondência de `sub` | A leitura indica claims configuradas por mappers e suporte a CORS |
| Logout iniciado pelo RP | RP-Initiated Logout §2 pede confirmação quando não há indicação válida da sessão | Logout local sempre pede confirmação | A jornada confirmou logout e a consulta online na segunda aplicação foi recusada depois | A leitura indica que hint válido pode dispensar confirmação |
| `client_credentials` | RFC 6749 §4.4 restringe o grant a cliente confidencial e recomenda não emitir refresh | Cliente de serviço separado, escopo e audiência de gestão | A jornada obteve token com credencial de serviço e audiência `/management` | A leitura indica conta de serviço de cliente confidencial e token sem refresh |

O resultado `redirect_internal_unclassified` da sonda significa apenas que a resposta redirecionou para uma rota interna do IdP. Não confirma que uma tela foi exibida, que houve autenticação, nem que a autorização foi concluída. A sonda valida o retorno cadastrado e o `state` antes de interpretar erros no callback. Um HTTP 200 e um redirect interno sem callback classificado também ficam neutros.

O código de saída zero indica que a coleta focal e as asserções da jornada terminaram. Não demonstra conformidade normativa.

A sonda isolada faz pedidos HTTP sintéticos e não submete formulários. A jornada de teste usa HTTPS local, fixture descartável, submits HTTP programáticos e valida os fluxos de ponta a ponta. Nenhuma das duas usa navegador. Portanto, os casos interativos da sonda não são uma medição de telas ou experiência de navegador.

## Reproduzir

Na raiz do IdP, prepare `L` conforme as [instruções do modificador de loopback](../contracts/prova-http/README.md#modificador-de-loopback). Com dependências locais já disponíveis, execute:

```sh
OIDC_PROBE=1 L="$L" bash demos/smoke.sh
```

O smoke registrado executou com a flag ligada. Depois da captura, ajustamos a ativação pelo ambiente e a leitura de `stdin`. A jornada não foi repetida após esses ajustes. A saída sanitizada e os hashes dos insumos estão em `.local/reviews/m21-oidc/` neste checkout, fora do material versionado.

## Intenção para 2.1.6

Estas são decisões para uma etapa futura e não estão implementadas nesta linha de base.

- Manter consentimento explícito e `nonce` obrigatório para pedidos OpenID Connect.
- Fazer `prompt=none` sem interface e responder `login_required` ou `consent_required` quando a interação for necessária.
- Permitir `openid` sem `resource` somente com vínculo ativo ao UserInfo do realm, mostrar o escopo efetivo e não emitir refresh token. Não escolher automaticamente uma API.
- Manter confirmação no logout local.

## Referências

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), em especial §§2, 3.1.2.1, 3.1.2.4, 3.1.2.6, 5.3 e 15.1
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
- [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), OAuth 2.0
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), PKCE
- [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707), Resource Indicators
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), segurança no OAuth 2.0
- Contratos locais de [pedido](oauth-pedido.md), [token](oauth-token.md), [UserInfo](oauth-userinfo.md), [logout](oauth-logout.md) e [descoberta](oauth-descoberta.md)
