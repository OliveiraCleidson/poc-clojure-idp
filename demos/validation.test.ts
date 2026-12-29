import { strict as assert } from "node:assert";
import { test } from "node:test";
import { generateKeyPair, SignJWT } from "jose";
import { authorize } from "./validation.ts";

test("API separa credencial inválida, escopo insuficiente, revogação e falha transitória", async () => {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const issuer = "https://idp.example/realms/a";
  const audience = "https://api.example";
  const policy = { issuer, audience, keys: async () => publicKey, scope: "demo:read" };
  const now = Math.floor(Date.now() / 1000);
  const token = async (typ: string, exp: number) => "Bearer " + await new SignJWT({
    client_id: "web", jti: "test", scope: "demo:read",
  }).setProtectedHeader({ alg: "RS256", typ }).setSubject("ana").setIssuer(issuer)
    .setAudience(audience).setIssuedAt(now - 2).setExpirationTime(exp).sign(privateKey);
  const access = await token("at+jwt", now + 250);
  assert.deepEqual(await authorize(access, policy), { status: 200, sub: "ana" });
  for (const other of [{ issuer: issuer + "b" }, { audience: issuer },
    { keys: async () => (await generateKeyPair("RS256")).publicKey }]) {
    assert.equal((await authorize(access, { ...policy, ...other })).status, 401);
  }
  assert.equal((await authorize(await token("JWT", now + 250), policy)).status, 401);
  assert.equal((await authorize(await token("at+jwt", now - 1), policy)).status, 401);
  assert.equal((await authorize(access, { ...policy, scope: "demo:write" })).status, 403);
  assert.equal((await authorize(access, { ...policy, active: async () => false })).status, 401);
  assert.equal((await authorize(access, { ...policy, active: async () => { throw new Error(); } })).status, 503);
});
