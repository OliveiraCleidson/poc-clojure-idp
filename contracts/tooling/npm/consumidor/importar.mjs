// Importa por nome a partir de ESM; não chama send(), portanto não há requisição.
import assert from "node:assert";
import { ListRealmUsersCommand, RealmAdminServiceClient } from "@poc-idp/admin-client";

assert.strictEqual(typeof RealmAdminServiceClient, "function");
assert.strictEqual(typeof ListRealmUsersCommand, "function");
console.log("import: ok");
