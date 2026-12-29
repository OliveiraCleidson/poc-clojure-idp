import { strict as assert } from "node:assert";
import { Readable } from "node:stream";
import { test } from "node:test";
import { ListRealmUsersCommand, RealmAdminServiceClient } from "@poc-idp/admin-client";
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
