import { readFileSync, statSync } from "node:fs";
import { createServer } from "node:https";
import type { RequestListener } from "node:http";
import * as oauth from "oauth4webapi";

export function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error("Configure " + name);
  return value;
}

export function uuid(value: string) {
  if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value)) throw new Error("UUID inválido");
  return value;
}

export function origin(value: string) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.origin !== value) throw new Error("Use uma origem HTTPS canônica");
  return value;
}

export function privateValue(path: string) {
  const file = statSync(path);
  if (!file.isFile() || (file.mode & 0o077) || file.uid !== process.getuid?.()) throw new Error("Arquivo privado exigido");
  const secret = readFileSync(path, "utf8").trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(secret)) throw new Error("Credencial inválida");
  return secret;
}

export function config() {
  const endpoint = origin(required("IDP_ORIGIN"));
  const realm = uuid(required("REALM"));
  return { endpoint, realm, issuer: endpoint + "/realms/" + realm };
}

export async function discovery(issuer: string) {
  const url = new URL(issuer);
  const response = await oauth.discoveryRequest(url, { signal: AbortSignal.timeout(5000) });
  const metadata = await oauth.processDiscoveryResponse(url, response);
  // O perfil do IdP tem destinos fixos. Nenhum dado do callback escolhe um destino.
  for (const [key, path] of Object.entries({
    authorization_endpoint: "/authorize", token_endpoint: "/token",
    jwks_uri: "/jwks", userinfo_endpoint: "/userinfo", introspection_endpoint: "/introspect",
  })) {
    if (metadata[key] !== issuer + path) throw new Error("Descoberta incompatível");
  }
  if (metadata.end_session_endpoint && metadata.end_session_endpoint !== issuer + "/end-session")
    throw new Error("Destino de saída inválido");
  return metadata;
}

export function serve(at: string, handle: RequestListener) {
  const url = new URL(origin(at));
  if (!["localhost", "127.0.0.1"].includes(url.hostname) || !url.port)
    throw new Error("Use uma porta de loopback");
  const server = createServer({
    key: readFileSync(required("TLS_KEY")), cert: readFileSync(required("TLS_CERT")),
    requestTimeout: 10000, headersTimeout: 10000,
  }, (req, res) => {
    res.setHeader("cache-control", "no-store");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("content-security-policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'");
    if (req.headers.host !== url.host || !req.url?.startsWith("/") || req.url.startsWith("//"))
      return res.writeHead(400).end();
    Promise.resolve(handle(req, res)).catch(() => {
      if (!res.headersSent) res.writeHead(502);
      res.end("Falha ao concluir a operação.");
    });
  });
  server.listen(Number(url.port), "127.0.0.1", () => console.log(at));
  return server;
}
