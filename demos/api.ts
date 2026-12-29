import { createRemoteJWKSet } from "jose";
import { config, origin, privateValue, required, serve, uuid } from "./common.ts";
import { authorize } from "./validation.ts";

const { issuer } = config();
const audience = origin(required("API_ORIGIN"));
const keys = createRemoteJWKSet(new URL(issuer + "/jwks"), { cacheMaxAge: 60000, timeoutDuration: 5000 });
const mode = required("VALIDATION");
if (mode !== "online" && mode !== "offline") throw new Error("VALIDATION deve ser online ou offline");
const resource = mode === "online" ? uuid(required("RESOURCE_ID")) : undefined;
const key = resource && privateValue(required("RESOURCE_SECRET_FILE"));

async function active(token: string) {
  const response = await fetch(issuer + "/introspect", {
    method: "POST", body: new URLSearchParams({ token }), signal: AbortSignal.timeout(5000), redirect: "error",
    headers: { Authorization: "Basic " + Buffer.from(resource + ":" + key).toString("base64") },
  });
  if (response.status !== 200) throw new Error("Introspecção indisponível");
  const body = await response.json();
  if (typeof body.active !== "boolean") throw new Error("Decisão inválida");
  return body.active;
}

export const apiServer = serve(audience, async (req, res) => {
  if (req.method !== "GET" || req.url !== "/profile") return res.writeHead(404).end();
  const decision = await authorize(req.headers.authorization ?? "", {
    issuer, audience, keys, scope: "demo:read", active: resource ? active : undefined,
  });
  if (decision.status === 401) res.setHeader("WWW-Authenticate", "Bearer");
  res.writeHead(decision.status, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ sub: decision.sub, status: decision.status }));
});
