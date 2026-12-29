import * as oauth from "oauth4webapi";
import { RealmAdminServiceClient, RealmAdminServiceServiceException } from "@poc-idp/admin-client";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import { origin, uuid } from "./common.ts";

type Authority = { session: string } | { app: string; token: () => Promise<string> };

// A validação precede a obtenção da credencial. O transporte Node não segue redirects.
export function client(endpoint: string, realm: string, authority: Authority) {
  const url = new URL(origin(endpoint));
  const prefix = "/realms/" + uuid(realm);
  const http = new NodeHttpHandler({ connectionTimeout: 3000, requestTimeout: 8000, throwOnRequestTimeout: true });
  return new RealmAdminServiceClient({
    endpoint, maxAttempts: 1,
    requestHandler: {
      async handle(...[request, options]: Parameters<NodeHttpHandler["handle"]>) {
        if (request.protocol !== "https:" || request.hostname !== url.hostname ||
          (request.port || 443) !== Number(url.port || 443) || request.username || request.password ||
          request.path.includes("%") || new URL(request.path, endpoint).pathname !== request.path)
          throw new Error("Destino recusado");
        if ("session" in authority) {
          if (request.method !== "GET" || request.path !== prefix + "/admin/users")
            throw new Error("Sessão fora do escopo");
          request.headers.cookie = "idp_session_" + realm + "=" + authority.session;
        } else {
          const base = prefix + "/management/" + uuid(authority.app);
          if (request.path !== base && !request.path.startsWith(base + "/"))
            throw new Error("Aplicação fora do escopo");
          request.headers.authorization = "Bearer " + await authority.token();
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
