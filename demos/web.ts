import { readFileSync } from "node:fs";
import * as oauth from "oauth4webapi";
import { config, discovery, origin, privateValue, required, serve, uuid } from "./common.ts";

export async function startWeb(sso: boolean) {
  const prefix = sso ? "SSO" : "WEB";
  const here = origin(required(prefix + "_ORIGIN"));
  const peer = origin(required((sso ? "WEB" : "SSO") + "_ORIGIN"));
  const api = origin(required("API_ORIGIN"));
  const { realm, issuer } = config();
  if (new Set([here, peer, api, new URL(issuer).origin]).size !== 4) throw new Error("Origens distintas exigidas");
  const as = await discovery(issuer);
  const client = { client_id: uuid(required(prefix + "_CLIENT")), id_token_signed_response_alg: "RS256" };
  const secret = process.env[prefix + "_SECRET_FILE"];
  const auth = secret ? oauth.ClientSecretBasic(privateValue(secret)) : oauth.None();
  const redirect = here + "/callback";
  const cookie = "__Host-idp-demo-" + prefix;
  const ui = "https://userinfo.invalid/realms/" + realm;
  type Login = { state: string; nonce: string; verifier: string; resource: string; until: number };
  type Session = { sub: string; access: string; refresh?: string; resource: string; until: number };
  const pending = new Map<string, Login>();
  const sessions = new Map<string, Session>();
  const fresh = () => oauth.generateRandomState();
  const options = () => ({ signal: AbortSignal.timeout(6000) });
  function escape(text: string) {
    return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
  }

  // Os dois clientes têm seus próprios cookies. Só o IdP decide se há SSO.
  return serve(here, async (req, res) => {
    res.setHeader("content-security-policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; form-action 'self' " + new URL(issuer).origin);
    if (req.method === "GET" && req.url === "/demo.css") {
      return res.writeHead(200, { "Content-Type": "text/css" }).end(readFileSync(new URL("./demo.css", import.meta.url)));
    }
    for (const store of [pending, sessions])
      for (const [key, value] of store) if (value.until <= Date.now()) store.delete(key);
    const ids = (req.headers.cookie ?? "").split(/;\s*/).filter(s => s.startsWith(cookie + "="));
    if (ids.length > 1) return res.writeHead(400).end();
    const id = ids[0]?.slice(cookie.length + 1) ?? "";
    const session = sessions.get(id);
    const url = new URL(req.url!, here);
    const go = (destination: string, next: string, ttl: number) => {
      res.setHeader("Set-Cookie", cookie + "=" + next + "; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=" + ttl);
      res.writeHead(303, { location: destination }).end();
    };
    if (req.method === "POST" && req.headers.origin !== here) return res.writeHead(403).end();
    if (req.method === "POST" && ["/login", "/authorize-api"].includes(url.pathname)) {
      const resource = url.pathname === "/login" ? ui : api;
      const login = { state: fresh(), verifier: oauth.generateRandomCodeVerifier(),
        nonce: oauth.generateRandomNonce(), resource, until: Date.now() + 300000 };
      const target = new URL(as.authorization_endpoint!);
      target.search = new URLSearchParams({
        client_id: client.client_id, response_type: "code", redirect_uri: redirect, resource,
        scope: resource === ui ? "openid userinfo:read" : "openid demo:read",
        state: login.state, nonce: login.nonce, code_challenge_method: "S256",
        code_challenge: await oauth.calculatePKCECodeChallenge(login.verifier),
      }).toString();
      pending.delete(id);
      sessions.delete(id);
      const key = fresh();
      pending.set(key, login);
      return go(target.href, key, 300);
    }
    if (req.method === "GET" && url.pathname === "/callback") {
      const attempt = pending.get(id);
      if (!attempt || url.origin !== here || url.searchParams.get("iss") !== issuer ||
          url.searchParams.get("state") !== attempt.state) return res.writeHead(400).end();
      pending.delete(id);
      let params;
      try {
        params = oauth.validateAuthResponse(as, client, url.searchParams, attempt.state);
      } catch (error) {
        if (error instanceof oauth.AuthorizationResponseError && error.error === "access_denied")
          return go("/?denied", "", 0);
        return res.writeHead(400).end();
      }
      const response = await oauth.authorizationCodeGrantRequest(as, client, auth, params, redirect, attempt.verifier,
        { ...options(), additionalParameters: { resource: attempt.resource } });
      const tokens = await oauth.processAuthorizationCodeResponse(as, client, response,
        { expectedNonce: attempt.nonce, requireIdToken: true });
      await oauth.validateApplicationLevelSignature(as, response, options());
      const claims = oauth.getValidatedIdTokenClaims(tokens)!;
      if (process.env.OIDC_PROBE === "1")
        console.log("OIDC_CLAIMS", JSON.stringify({
          auth_time: Object.hasOwn(claims, "auth_time"),
          acr: Object.hasOwn(claims, "acr"),
          amr: Object.hasOwn(claims, "amr"),
        }));
      if (attempt.resource === ui) {
        const info = await oauth.userInfoRequest(as, client, tokens.access_token, options());
        await oauth.processUserInfoResponse(as, client, claims.sub, info);
      }
      if (attempt.until <= Date.now() || claims.exp <= Date.now() / 1000) return res.writeHead(401).end();
      const key = fresh();
      const ttl = Math.min(300, Math.floor(claims.exp - Date.now() / 1000));
      sessions.set(key, { sub: claims.sub, resource: attempt.resource, access: tokens.access_token,
        refresh: tokens.refresh_token, until: Date.now() + ttl * 1000 });
      return go("/", key, ttl);
    }
    if (req.method === "POST" && url.pathname === "/logout") {
      pending.delete(id);
      sessions.delete(id);
      return go(as.end_session_endpoint ?? "/", "", 0);
    }
    if (req.method === "POST" && url.pathname === "/refresh" && session?.refresh && secret) {
      const previous = session.refresh;
      session.refresh = undefined;
      const response = await oauth.refreshTokenGrantRequest(as, client, auth, previous, options());
      const tokens = await oauth.processRefreshTokenResponse(as, client, response);
      if (sessions.get(id) !== session || session.until <= Date.now()) return res.writeHead(401).end();
      session.access = tokens.access_token;
      session.refresh = tokens.refresh_token;
      return res.writeHead(303, { location: "/" }).end();
    }
    if (req.method === "GET" && url.pathname === "/profile" && session?.resource === api) {
      const response = await fetch(api + "/profile", {
        headers: { Authorization: "Bearer " + session.access }, signal: AbortSignal.timeout(5000), redirect: "error",
      });
      const profile = await response.json();
      if (response.ok && profile.sub !== session.sub) return res.writeHead(403).end();
      return res.writeHead(response.status, { "Content-Type": "application/json" })
        .end(JSON.stringify({ status: response.status, sub: response.ok ? session.sub : undefined }));
    }
    if (req.method !== "GET" || url.pathname !== "/") return res.writeHead(404).end();
    const button = (path: string, label: string) => '<form method="post" action="' + path + '"><button>' + label + '</button></form>';
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Referrer-Policy": "same-origin" });
    const status = session ? 'Conta ' + escape(session.sub) : 'Sem sessão local';
    const description = session?.resource === api ? 'A API exige o escopo demo:read.'
      : session ? 'O identificador do UserInfo confere com o ID token.' : 'Escolha uma das duas autorizações.';
    res.end('<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<title>Demo ' + prefix + '</title><link rel="stylesheet" href="/demo.css"><main>' +
      '<small>IdP &nbsp; / &nbsp; ' + prefix + '</small><h1>' + (sso ? 'Login compartilhado' : 'Identidade e acesso') + '</h1>' +
      '<p>Emissor <code>' + escape(issuer) + '</code></p><section><strong>' + status + '</strong>' +
      (url.searchParams.has("denied") && !session ? '<p>Você recusou o acesso.</p>' : '') +
      '<p>' + description + '</p>' +
      (session?.resource === api ? '<p><a href="/profile">Consultar perfil protegido</a></p>' : '') +
      (session?.refresh ? button("/refresh", "Renovar acesso") : '') +
      (session ? button("/logout", "Sair e confirmar no IdP") : '') + '</section>' +
      button("/login", "Entrar e consultar UserInfo") + button("/authorize-api", "Entrar para usar a API") +
      '<p><a href="' + escape(peer) + '">Abrir a demo ' + (sso ? 'Web' : 'SSO') + ' →</a></p></main></html>');
  });
}

if (import.meta.main) await startWeb(process.argv[2] === "sso");
