// Importa e instancia; não chama send(), portanto não há requisição.
const assert = require("node:assert");
const path = require("node:path");

const pacote = require.resolve("@poc-idp/admin-client");
assert(pacote.startsWith(path.join(__dirname, "node_modules") + path.sep), "pacote fora do consumidor");

const { RealmAdminServiceClient, ListRealmUsersCommand } = require("@poc-idp/admin-client");
const client = new RealmAdminServiceClient({ endpoint: "http://127.0.0.1:1" });
const command = new ListRealmUsersCommand({ realm: "11111111-2222-4333-8444-555555555555" });
assert(command instanceof ListRealmUsersCommand);
assert.strictEqual(typeof client.send, "function");
client.destroy();
console.log("require: ok");
