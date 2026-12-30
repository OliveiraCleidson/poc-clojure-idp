import * as oauth from "oauth4webapi";
import { RealmAdminServiceClient, RealmAdminServiceServiceException } from "@poc-idp/admin-client";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import { origin, uuid } from "./common.ts";

type Authority = { session: string } | { app: string; token: () => Promise<string> } |
  { rename: { session: string; csrf: string; targetRealm: string } };

// A validação precede a obtenção da credencial. O transporte Node não segue redirects.
export function client(endpoint: string, realm: string, authority: Authority) {
  const url = new URL(origin(endpoint));
  realm = uuid(realm);
  const prefix = "/realms/" + realm;
  let scopedAuthority: Authority = authority;
  if ("rename" in authority) {
    const rename = {
      session: authority.rename.session,
      csrf: authority.rename.csrf,
      targetRealm: uuid(authority.rename.targetRealm),
    };
    if (!/^[A-Za-z0-9_-]{43}$/.test(rename.session) || !/^[A-Za-z0-9_-]{43}$/.test(rename.csrf) ||
        rename.targetRealm === realm) throw new Error("Autoridade de rename recusada");
    scopedAuthority = Object.freeze({ rename: Object.freeze(rename) });
  }
  const http = new NodeHttpHandler({ connectionTimeout: 3000, requestTimeout: 8000, throwOnRequestTimeout: true });
  return new RealmAdminServiceClient({
    endpoint, maxAttempts: 1,
    requestHandler: {
      async handle(...[request, options]: Parameters<NodeHttpHandler["handle"]>) {
        if (request.protocol !== "https:" || request.hostname !== url.hostname ||
          (request.port || 443) !== Number(url.port || 443) || request.username || request.password ||
          request.path.includes("%") || new URL(request.path, endpoint).pathname !== request.path)
          throw new Error("Destino recusado");
        if ("session" in scopedAuthority) {
          if (request.method !== "GET" || request.path !== prefix + "/admin/users")
            throw new Error("Sessão fora do escopo");
          request.headers.cookie = "idp_session_" + realm + "=" + scopedAuthority.session;
        } else if ("app" in scopedAuthority) {
          const base = prefix + "/management/" + uuid(scopedAuthority.app);
          if (request.path !== base && !request.path.startsWith(base + "/"))
            throw new Error("Aplicação fora do escopo");
          request.headers.authorization = "Bearer " + await scopedAuthority.token();
        } else {
          const target = scopedAuthority.rename.targetRealm;
          if (request.query && Object.keys(request.query).length > 0)
            throw new Error("Query fora do escopo de rename");
          const expectedPath = prefix + "/installation/realms/" + target + "/rename";
          const csrf = Object.entries(request.headers).filter(([key]) => key.toLowerCase() === "x-csrf-token");
          const forbidden = Object.keys(request.headers).some(key =>
            ["authorization", "cookie", "origin"].includes(key.toLowerCase()));
          if (request.method !== "POST" || target === realm || request.path !== expectedPath ||
              csrf.length !== 1 || csrf[0][1] !== scopedAuthority.rename.csrf || forbidden)
            throw new Error("Rename fora do escopo confiável");
          request.headers.cookie = "idp_session_" + realm + "=" + scopedAuthority.rename.session +
            "; idp_csrf_" + realm + "=" + scopedAuthority.rename.csrf;
          request.headers.origin = url.origin;
          const result = await http.handle(request, options);
          if (result.response.statusCode >= 300 && result.response.statusCode < 400) {
            result.response.body.resume();
            throw new Error("Redirect recusado");
          }
          return result;
        }
        return http.handle(request, options);
      },
      destroy: () => http.destroy(),
    },
  });
}

export function serviceToken(issuer: string, id: string, secret: () => string, scope: string) {
  const metadata = { issuer, token_endpoint: issuer + "/token" };
  const service = { client_id: uuid(id) };
  let current: { value: string; until: number } | undefined;
  let pending: Promise<string> | undefined;
  async function issue() {
    const start = performance.now();
    const response = await oauth.clientCredentialsGrantRequest(metadata, service,
      oauth.ClientSecretBasic(secret()), { resource: issuer + "/management", scope },
      { signal: AbortSignal.timeout(5000) });
    const token = await oauth.processClientCredentialsResponse(metadata, service, response);
    if (token.token_type !== "bearer" || token.scope !== scope || !token.expires_in ||
        token.expires_in > 300 || !/^[\w-]{43}$/.test(token.access_token))
      throw new Error("Resposta de serviço inválida");
    current = { value: token.access_token, until: start + (token.expires_in - 5) * 1000 };
    return current.value;
  }
  return async () => {
    if (current && performance.now() < current.until) return current.value;
    pending ??= issue().finally(() => { pending = undefined; });
    return pending;
  };
}

export function report(error: unknown) {
  if (error instanceof RealmAdminServiceServiceException) {
    const { name, $metadata } = error;
    const { correlationId, error: detail } = error as { correlationId?: string; error?: { code: string } };
    return { name, status: $metadata.httpStatusCode, correlationId, code: detail?.code };
  }
  if (error instanceof oauth.ResponseBodyError) return { status: error.status, code: error.error };
  if (error instanceof Error) {
    const response = (error as Error & { $response?: { statusCode?: number; headers?: Record<string, unknown> } }).$response;
    if (response) {
      const correlationId = response.headers?.["x-correlation-id"];
      const result: { status?: number; correlationId?: string } = {};
      if (typeof response.statusCode === "number") result.status = response.statusCode;
      if (typeof correlationId === "string") result.correlationId = correlationId;
      return result;
    }
  }
  return { code: "client_or_transport_failure" };
}
