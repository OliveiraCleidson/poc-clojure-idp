import * as oauth from "oauth4webapi";
import { readFileSync, writeSync } from "node:fs";

type Profile = "idp" | "keycloak";
const profile = process.argv[2];
if (profile !== "idp" && profile !== "keycloak") throw new Error("Use idp ou keycloak");
const prefix = "OIDC_" + profile.toUpperCase() + "_";
function required(name: string) {
  const value = process.env[prefix + name];
  if (!value) throw new Error("Configure " + prefix + name);
  return value;
}
const issuer = new URL(required("ISSUER"));
if (issuer.protocol !== "https:" || !["localhost", "127.0.0.1"].includes(issuer.hostname) ||
    !issuer.port || issuer.username || issuer.password || issuer.search || issuer.hash)
  throw new Error("O emissor precisa usar HTTPS em loopback com porta explícita");
const client = { client_id: required("CLIENT_ID") };
const redirect = new URL(required("REDIRECT_URI"));
if (redirect.protocol !== "https:" || !["localhost", "127.0.0.1"].includes(redirect.hostname) || !redirect.port)
  throw new Error("O retorno precisa usar HTTPS em loopback com porta explícita");
const resource = required("RESOURCE");
const resourceUrl = new URL(resource);
if (resourceUrl.protocol !== "https:" || !["localhost", "127.0.0.1"].includes(resourceUrl.hostname) || !resourceUrl.port)
  throw new Error("O recurso precisa usar HTTPS em loopback com porta explícita");
const out: Array<Record<string, string | number>> = [];
const stdin = process.stdin.isTTY ? "" : readFileSync(0, "utf8");
const sessionCookie = stdin ? (JSON.parse(stdin) as { sessionCookie?: string }).sessionCookie : undefined;
function record(caseName: string, outcome: string, detail = "") {
  out.push({ case: caseName, outcome, ...(detail ? { detail } : {}) });
}

const response = await oauth.discoveryRequest(issuer, { signal: AbortSignal.timeout(5000) });
const metadata = await oauth.processDiscoveryResponse(issuer, response);
if (metadata.issuer !== issuer.href.replace(/\/$/, "")) throw new Error("Issuer divergente na descoberta");
for (const endpoint of [metadata.authorization_endpoint, metadata.token_endpoint, metadata.userinfo_endpoint,
  metadata.end_session_endpoint].filter(Boolean))
  if (new URL(endpoint!).origin !== issuer.origin) throw new Error("Endpoint fora do perfil local");
record("discovery", "ok", [metadata.authorization_endpoint, metadata.token_endpoint,
  metadata.userinfo_endpoint, metadata.end_session_endpoint].filter(Boolean).length + " endpoints anunciados");

async function authorizationCase(name: string, extra: Record<string, string>, options: {
  omitResource?: boolean; omitChallenge?: boolean; omitNonce?: boolean; cookie?: string;
} = {}) {
  const url = new URL(metadata.authorization_endpoint!);
  const state = oauth.generateRandomState();
  const nonce = oauth.generateRandomNonce();
  const verifier = oauth.generateRandomCodeVerifier();
  const challenge = await oauth.calculatePKCECodeChallenge(verifier);
  const params: Record<string, string> = {
    client_id: client.client_id, response_type: "code", redirect_uri: redirect.href,
    scope: extra.scope ?? "openid demo:read", state,
    ...(options.omitNonce ? {} : { nonce }),
    code_challenge_method: "S256",
    ...(options.omitChallenge ? {} : { code_challenge: challenge }),
    ...(options.omitResource ? {} : { resource }), ...extra,
  };
  url.search = new URLSearchParams(params).toString();
  const headers = options.cookie ? { cookie: options.cookie } : undefined;
  const result = await fetch(url, { headers, redirect: "manual", signal: AbortSignal.timeout(5000) });
  let outcome = "http_" + result.status;
  let detail = "";
  const location = result.headers.get("location");
  if (location) {
    try {
      const returned = new URL(location, url);
      const onCallback = returned.origin === redirect.origin && returned.pathname === redirect.pathname && !returned.hash;
      const originalQueryMatches = [...redirect.searchParams].every(([key, value]) => returned.searchParams.getAll(key).includes(value));
      const responseState = returned.searchParams.get("state");
      if (onCallback && originalQueryMatches && responseState === state) {
        const error = returned.searchParams.get("error");
        if (error && ["invalid_request", "invalid_scope", "invalid_target", "unsupported_response_type", "access_denied",
          "login_required", "interaction_required", "consent_required", "account_selection_required"].includes(error)) {
          outcome = "protocol_error";
          detail = error;
        } else if (returned.searchParams.has("code")) outcome = "authorization_code_returned";
        else outcome = "callback_without_code_or_error";
      } else if (returned.origin === issuer.origin) outcome = "redirect_internal_unclassified";
      else outcome = "redirect_elsewhere";
    } catch { outcome = "invalid_location"; }
  } else if (result.ok) outcome = "http_200_unclassified";
  await result.body?.cancel();
  record(name, outcome, detail);
}

await authorizationCase("openid_isolado", { scope: "openid" }, { omitResource: true });
await authorizationCase("resource_recusado", { resource: resource + "/unregistered" });
await authorizationCase("pkce_s256", {});
await authorizationCase("nonce_omitido", {}, { omitNonce: true });
await authorizationCase("pkce_sem_challenge", {}, { omitChallenge: true });
await authorizationCase("pkce_metodo_invalido", { code_challenge_method: "plain" });
await authorizationCase("prompt_none_sem_sessao", { prompt: "none" });
if (profile === "idp" && sessionCookie) {
  await authorizationCase("prompt_none_com_sessao", { prompt: "none" }, { cookie: sessionCookie });
} else record("prompt_none_com_sessao", "not_measured", "no profile session provided");
await authorizationCase("prompt_login", { prompt: "login" });
await authorizationCase("max_age_zero", { max_age: "0" });
await authorizationCase("max_age_60", { max_age: "60" });
await authorizationCase("acr_values", { acr_values: "synthetic:level:1" });
await authorizationCase("claims_locales", { claims_locales: "pt-BR" });

for (const [caseName, reason] of Object.entries({
  login: "requires interactive form submission",
  sso: "requires separate application browser session",
  client_credentials: "separate service credential and management audience required",
  userinfo: "requires an access token from authorization_code",
  logout: "requires a completed browser session and confirmation",
})) record(caseName, "not_measured", reason);

writeSync(1, out.map(item => JSON.stringify(item)).join("\n") + "\n");
process.exit(0);
