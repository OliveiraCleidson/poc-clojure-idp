// Prova HTTP local. As contas entram por stdin. O roteiro não emula as políticas de um navegador.
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import * as sdk from "@poc-idp/admin-client";
import { config, required, privateValue } from "./common.ts";
import { client, serviceToken, report } from "./sdk.ts";
import { startWeb } from "./web.ts";

const fixture = JSON.parse(readFileSync(0, "utf8"));
Object.assign(process.env, fixture.env);
const { endpoint, realm, issuer } = config();
const web = required("WEB_ORIGIN"), sso = required("SSO_ORIGIN");
const cookies = new Map<string, Map<string, string>>();
let stage = "inicialização";
function check(ok: unknown): asserts ok {
  if (!ok) throw new Error("Resultado inesperado");
}

async function request(at: string, data?: Record<string, string>): Promise<Response> {
  const { origin, hostname } = new URL(at);
  check([endpoint, web, sso].includes(origin));
  const jar = cookies.get(hostname) ?? new Map<string, string>();
  const headers = new Headers();
  if (jar.size) headers.set("cookie", [...jar.values()].join("; "));
  if (data) headers.set("origin", origin);
  const response = await fetch(at, {
    headers, redirect: "manual", signal: AbortSignal.timeout(8000),
    method: data ? "POST" : "GET", body: data && new URLSearchParams(data),
  });
  for (const item of response.headers.getSetCookie()) {
    const pair = item.split(";")[0]!;
    jar.set(pair.split("=")[0]!, pair);
  }
  cookies.set(hostname, jar);
  return response;
}

async function follow(response: Response) {
  for (let i = 0; i < 6 && response.status === 303; i++) {
    const location = response.headers.get("location");
    check(location);
    await response.body?.cancel();
    response = await request(new URL(location, response.url).href);
  }
  if (!response.ok) console.error("HTTP", response.status);
  check(response.status === 200);
  return response.text();
}

async function submit(page: string, action: string, data: Record<string, string>) {
  const path = /<form method="post" action="([^"]+)"/.exec(page)?.[1];
  check(path && path.endsWith(action) && path.startsWith("/realms/" + realm + "/"));
  for (const [, key, value] of page.matchAll(/type="hidden" name="(proof|csrf)" value="([^"]+)"/g)) data[key] = value;
  check(data.proof);
  return follow(await request(endpoint + path, data));
}

async function enter(at: string, first: boolean) {
  stage = first ? "login" : "SSO";
  let page = await follow(await request(at + (first ? "/login" : "/authorize-api"), {}));
  if (first) page = await submit(page, "/login", { email: fixture.email, password: fixture.password });
  stage += " e consentimento";
  page = await submit(page, "/decision", { decision: "allow" });
  check(page.includes("Conta " + fixture.user_id));
}

async function management() {
  const application = required("APPLICATION");
  const token = serviceToken(issuer, required("SERVICE"), () => privateValue(required("SECRET_FILE")), "app:read app:rename");
  const service = client(endpoint, realm, { app: application, token });
  const admin = client(endpoint, realm, { session: fixture.session });
  try {
    stage = "admin";
    const page = await admin.send(new sdk.ListRealmUsersCommand({ realm }));
    check(page.users?.some(u => u.id === fixture.user_id));
    stage = "M2M";
    const change = { realm, application, name: "Web Demo", idempotencyKey: randomUUID() };
    for (let i = 0; i < 2; i++) check((await service.send(new sdk.RenameApplicationCommand(change))).changed);
    if (process.env.OIDC_PROBE === "1") console.log("OIDC client_credentials ok audience=management");
    check((await service.send(new sdk.GetApplicationCommand({ realm, application }))).name === change.name);
    const denied = await service.send(new sdk.ListApplicationUsersCommand({ realm, application })).then(() => false,
      e => e instanceof sdk.Forbidden && !!e.correlationId && e.error?.code === "forbidden");
    check(denied);
    console.log("OK SDK administrativa, serviço, repetição e 403 tipado");
    stage = "gestão delegada";
    const scopes = "users:read invites:create invites:read invites:resend invites:cancel access:grant access:revoke events:read";
    const delegated = client(endpoint, realm, { app: application,
      token: serviceToken(issuer, required("SERVICE"), () => privateValue(required("SECRET_FILE")), scopes) });
    try {
      const base = { realm, application };
      const write = () => ({ ...base, idempotencyKey: randomUUID() });
      const invite = { ...write(), user: fixture.guest };
      const { invitation } = await delegated.send(new sdk.InviteUserCommand(invite));
      check(invitation && (await delegated.send(new sdk.InviteUserCommand(invite))).invitation === invitation);
      const repeat = await delegated.send(new sdk.ResendInvitationCommand({ ...write(), invitation }));
      check(repeat.invitation && repeat.invitation !== invitation);
      await delegated.send(new sdk.CancelInvitationCommand({ ...write(), invitation: repeat.invitation }));
      const list = await delegated.send(new sdk.ListInvitationsCommand(base));
      check(list.total === 2 && list.items?.every(i => i.status === "cancelled"));
      const granted = await delegated.send(new sdk.GrantAccessCommand({ ...write(), user: fixture.guest }));
      const users = await delegated.send(new sdk.ListApplicationUsersCommand({ ...base, limit: 1, offset: 1 }));
      check(users.total === 2 && users.items?.length === 1);
      await delegated.send(new sdk.RevokeAccessCommand({ ...write(), user: fixture.guest }));
      const events = await delegated.send(new sdk.ListApplicationEventsCommand(base));
      check(events.items?.filter(e => e.action === "issue").length === 2);
      const serviceId = required("SERVICE");
      const audited = (correlation: string | undefined, action: string, actor: string, target?: string) => {
        const found = events.items?.filter(e => e.correlation === correlation) ?? [];
        check(correlation && found.length === 1);
        const event = found[0]!;
        check(event.action === action && event.actor === actor && event.service === serviceId && event.target === target);
      };
      const { create, rotate, credential } = fixture.audit;
      check(credential && fixture.guest);
      audited(create, "create", "legacy:unknown");
      audited(rotate, "rotate", "cli:operator", credential);
      audited(granted.correlationId, "access:grant", serviceId, fixture.guest);
      console.log("OK convites, concessão, paginação, retirada, autoria e reutilização de tokens");
    } finally { delegated.destroy(); }
  } finally { service.destroy(); admin.destroy(); }
}

const servers = [(await import("./api.ts")).apiServer];
function oidcProbe() {
  const env = {
    PATH: process.env.PATH,
    TLS_CERT: process.env.TLS_CERT,
    NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS,
    OIDC_IDP_ISSUER: issuer,
    OIDC_IDP_CLIENT_ID: required("SSO_CLIENT"),
    OIDC_IDP_REDIRECT_URI: sso + "/callback",
    OIDC_IDP_RESOURCE: required("API_ORIGIN"),
  };
  const sessionCookie = [...(cookies.get("127.0.0.1")?.values() ?? [])]
    .find(value => value.startsWith("idp_session_" + realm + "=")) ?? "";
  const result = spawnSync("node", ["demos/oidc.ts", "idp"], {
    env, input: JSON.stringify({ sessionCookie }), encoding: "utf8", timeout: 30000,
  });
  for (const line of (result.stdout ?? "").trim().split("\n").filter(Boolean)) {
    const item = JSON.parse(line) as { case: string; outcome: string; detail?: string };
    if (!/^[a-z0-9_]+$/.test(item.case) || !/^[a-z0-9_]+$/.test(item.outcome) ||
        (item.detail && !/^[a-z0-9_: -]{1,80}$/.test(item.detail))) throw new Error("Relato OIDC inválido");
    console.log(["OIDC", item.case, item.outcome, item.detail].filter(Boolean).join(" "));
  }
  if (result.error || result.status !== 0) {
    const childError = result.error as NodeJS.ErrnoException | undefined;
    console.log("OIDC_FAILURE_CHILD", JSON.stringify({ status: result.status, error: childError?.code ?? null }));
    throw new Error("Prova OIDC por perfil falhou");
  }
}
try {
  servers.push(await startWeb(false), await startWeb(true));
  await management();
  await enter(web, true);
  stage = "consentimento recusado";
  const page = await follow(await request(sso + "/authorize-api", {}));
  const denied = await submit(page, "/decision", { decision: "deny" });
  check(denied.includes("Sem sessão local") && denied.includes("Você recusou"));
  await enter(sso, false);
  stage = "API e renovação";
  await follow(await request(sso + "/refresh", {}));
  const profile = JSON.parse(await follow(await request(sso + "/profile")));
  check(profile.sub === fixture.user_id);
  console.log("OK PKCE, UserInfo, SSO, renovação e introspecção");
  if (process.env.OIDC_PROBE === "1") {
    stage = "parâmetros OIDC";
    oidcProbe();
  }
  stage = "logout";
  const confirmation = await follow(await request(web + "/logout", {}));
  await submit(confirmation, "/confirm", {});
  check((await request(sso + "/profile")).status === 401);
  console.log("OK logout confirmado e recusa online na segunda aplicação");
} catch (error) {
  console.log("OIDC_FAILURE", stage, JSON.stringify(report(error)));
  process.exitCode = 1;
} finally {
  for (const server of servers) { server.close(); server.closeAllConnections(); }
}
