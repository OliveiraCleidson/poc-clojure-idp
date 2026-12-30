import { strict as assert } from "node:assert";
import { Readable } from "node:stream";
import { test } from "node:test";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import { Forbidden, ListRealmUsersCommand, RealmAdminServiceClient, RenameRealmCommand } from "@poc-idp/admin-client";
import { client } from "./sdk.ts";
import { report } from "./sdk.ts";

test("report distingue desserialização com resposta de falha de transporte", async () => {
  const command = new ListRealmUsersCommand({ realm: "00000000-0000-0000-0000-000000000001" });
  const responseClient = new RealmAdminServiceClient({
    endpoint: "https://localhost:18443",
    maxAttempts: 1,
    requestHandler: {
      async handle() {
        return {
          response: {
            statusCode: 503,
            headers: { "x-correlation-id": "corr-synthetic" },
            body: Readable.from(["synthetic response body must not appear"]),
          },
          output: {},
        };
      },
      destroy() {},
    },
  });
  await assert.rejects(responseClient.send(command), error => {
    assert.deepEqual(report(error), { status: 503, correlationId: "corr-synthetic" });
    return true;
  });

  const transportClient = new RealmAdminServiceClient({
    endpoint: "https://localhost:18443",
    maxAttempts: 1,
    requestHandler: {
      async handle() { throw new Error("private transport detail"); },
      destroy() {},
    },
  });
  await assert.rejects(transportClient.send(command), error => {
    assert.deepEqual(report(error), { code: "client_or_transport_failure" });
    return true;
  });
});

const masterRealm = "00000000-0000-0000-0000-000000000001";
const targetRealm = "00000000-0000-0000-0000-000000000002";
const session = "s".repeat(43);
const csrf = "c".repeat(43);
const authority = { rename: { session, csrf, targetRealm } };
const renameCommand = (target = targetRealm, csrf = authority.rename.csrf) =>
  new RenameRealmCommand({ masterRealmId: masterRealm, targetRealmId: target, csrfToken: csrf, name: "Nome sintético" });
const response = (statusCode: number) => ({ response: { statusCode, headers: {}, body: Readable.from(["{\"changed\":true}"]) }, output: {} });

test("GET de usuários mantém o cookie de sessão anterior", async t => {
  let sent: { method?: string; path?: string; headers?: Record<string, string> } | undefined;
  t.mock.method(NodeHttpHandler.prototype, "handle", async function(request: any) {
    sent = request; return response(200) as any;
  });
  const api = client("https://idp.example", masterRealm, { session });
  await api.send(new ListRealmUsersCommand({ realm: masterRealm }));
  assert.equal(sent?.method === "GET" && sent?.path === "/realms/" + masterRealm + "/admin/users", true);
  assert.equal(sent?.headers?.cookie === "idp_session_" + masterRealm + "=" + session, true);
});

test("rename vincula origem, master, alvo e credenciais confiáveis sem Authorization", async t => {
  let calls = 0;
  let sent: { protocol?: string; hostname?: string; method?: string; path?: string; headers?: Record<string, string> } | undefined;
  t.mock.method(NodeHttpHandler.prototype, "handle", async function(request: any) {
    calls++; sent = request; return response(200) as any;
  });
  const api = client("https://idp.example", masterRealm, authority);
  await api.send(renameCommand());
  assert.equal(calls, 1);
  assert.equal(sent?.protocol === "https:" && sent?.hostname === "idp.example" && sent?.method === "POST", true);
  assert.equal(sent?.path === "/realms/" + masterRealm + "/installation/realms/" + targetRealm + "/rename", true);
  const headers = sent?.headers ?? {};
  assert.equal(Object.keys(headers).filter(k => k.toLowerCase() === "x-csrf-token").length === 1, true);
  assert.equal(Object.entries(headers).some(([k, v]) => k.toLowerCase() === "x-csrf-token" && v === authority.rename.csrf), true);
  assert.equal(headers.origin === "https://idp.example", true);
  assert.equal(headers.cookie === "idp_session_" + masterRealm + "=" + session + "; idp_csrf_" + masterRealm + "=" + csrf, true);
  assert.equal(Object.keys(headers).some(k => k.toLowerCase() === "authorization"), false);
});

test("rename modela 403 reauthentication_required com correlação e uma chamada", async t => {
  const correlationId = "00000000-0000-0000-0000-000000000009";
  let calls = 0;
  t.mock.method(NodeHttpHandler.prototype, "handle", async function() {
    calls++;
    return {
      response: {
        statusCode: 403,
        headers: {
          "x-amzn-errortype": "Forbidden",
          "x-correlation-id": correlationId,
          "content-type": "application/json",
        },
        body: Readable.from(["{\"error\":{\"code\":\"reauthentication_required\"}}"]),
      },
      output: {},
    } as any;
  });
  const api = client("https://idp.example", masterRealm, authority);
  await assert.rejects(api.send(renameCommand()), error => {
    assert.equal(error instanceof Forbidden, true);
    assert.deepEqual(report(error), {
      name: "Forbidden", status: 403, correlationId, code: "reauthentication_required",
    });
    return true;
  });
  assert.equal(calls, 1);
});

test("rename recusa alvo trocado e CSRF divergente antes do transporte", async t => {
  let calls = 0;
  t.mock.method(NodeHttpHandler.prototype, "handle", async function() { calls++; return response(200) as any; });
  const api = client("https://idp.example", masterRealm, authority);
  await assert.rejects(api.send(renameCommand("00000000-0000-0000-0000-000000000003")));
  await assert.rejects(api.send(renameCommand(targetRealm, "x".repeat(43))));
  assert.equal(calls, 0);
});

test("rename fixa a autoridade no momento da criação do cliente", async t => {
  let calls = 0;
  let sent: { path?: string; headers?: Record<string, string> } | undefined;
  const mutable = { rename: { session, csrf, targetRealm } };
  t.mock.method(NodeHttpHandler.prototype, "handle", async function(request: any) {
    calls++; sent = request; return response(200) as any;
  });
  const api = client("https://idp.example", masterRealm, mutable);
  mutable.rename.session = "x".repeat(43);
  mutable.rename.csrf = "y".repeat(43);
  mutable.rename.targetRealm = "00000000-0000-0000-0000-000000000003";
  await assert.rejects(api.send(renameCommand("00000000-0000-0000-0000-000000000003")));
  assert.equal(calls, 0);
  await api.send(renameCommand());
  assert.equal(calls, 1);
  assert.equal(sent?.path === "/realms/" + masterRealm + "/installation/realms/" + targetRealm + "/rename", true);
  assert.equal(sent?.headers?.cookie === "idp_session_" + masterRealm + "=" + session + "; idp_csrf_" + masterRealm + "=" + csrf, true);
});

test("rename recusa query antes de oferecer credenciais", async t => {
  let calls = 0;
  t.mock.method(NodeHttpHandler.prototype, "handle", async function() { calls++; return response(200) as any; });
  const api = client("https://idp.example", masterRealm, authority);
  api.middlewareStack.add(next => async args => {
    (args.request as { query?: Record<string, string> }).query = { probe: "synthetic" };
    return next(args);
  }, { step: "finalizeRequest", name: "inject-synthetic-query" });
  await assert.rejects(api.send(renameCommand()));
  assert.equal(calls, 0);
});

test("rename faz uma chamada em 503, redirect ou resposta perdida", async t => {
  let status = 503; let calls = 0; let drained = false;
  t.mock.method(NodeHttpHandler.prototype, "handle", async function() {
    calls++;
    if (status === 0) throw new Error("synthetic transport loss");
    const body = status === 302 ? new Readable({
      read() { this.push(Buffer.from("synthetic redirect body")); this.push(null); },
    }) : Readable.from(["synthetic response body"]);
    if (status === 302) body.on("end", () => { drained = true; });
    return { response: { statusCode: status, headers: {}, body }, output: {} } as any;
  });
  const api = client("https://idp.example", masterRealm, authority);
  await assert.rejects(api.send(renameCommand())); assert.equal(calls, 1);
  status = 302; await assert.rejects(api.send(renameCommand()));
  await new Promise<void>(resolve => setImmediate(resolve));
  assert.equal(calls, 2); assert.equal(drained, true);
  status = 0; await assert.rejects(api.send(renameCommand())); assert.equal(calls, 3);
});
