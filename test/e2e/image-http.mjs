import assert from 'node:assert/strict';

const base = process.env.IDP_IMAGE_ORIGIN;
const realm = process.env.POC_TEST_REALM_ID;
const email = 'image-fixture@example.test';
const password = 'Synthetic-image-pass-2026!';
assert.ok(base && realm);

const loginUrl = `${base}/realms/${realm}/login`;
const loginPage = await fetch(loginUrl, { signal: AbortSignal.timeout(15000) });
assert.equal(loginPage.status, 200);
assert.match(await loginPage.text(), /lang="pt-BR"/);
const csrfCookie = loginPage.headers.getSetCookie().find(value => value.startsWith(`idp_csrf_${realm}=`));
assert.ok(csrfCookie);
const [cookiePair] = csrfCookie.split(';', 1);
const csrf = decodeURIComponent(cookiePair.slice(cookiePair.indexOf('=') + 1));
const reset = await fetch(loginUrl, {
  method: 'POST',
  redirect: 'manual',
  signal: AbortSignal.timeout(15000),
  headers: { Origin: base, Cookie: cookiePair, 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ csrf, email, password: 'Synthetic-image-reset-2026!' }),
});
assert.equal(reset.status, 401, 'repetir o provisionamento não redefine a senha');
const response = await fetch(loginUrl, {
  method: 'POST',
  signal: AbortSignal.timeout(15000),
  redirect: 'manual',
  headers: { Origin: base, Cookie: cookiePair, 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ csrf, email, password }),
});
assert.equal(response.status, 303);
assert.equal(response.headers.get('location'), `/realms/${realm}/session`);
const sessionCookie = response.headers.getSetCookie().find(value => value.startsWith(`idp_session_${realm}=`));
assert.ok(sessionCookie);
assert.match(sessionCookie, /HttpOnly/);
assert.match(sessionCookie, /SameSite=Lax/);
assert.match(sessionCookie, new RegExp(`Path=/realms/${realm}/`));
const sessionPair = sessionCookie.split(';', 1)[0];
assert.ok(sessionPair.split('=')[1], 'token de sessão não vazio');
const session = await fetch(`${base}/realms/${realm}/session`, { headers: { Cookie: `${cookiePair}; ${sessionPair}` }, signal: AbortSignal.timeout(15000) });
assert.equal(session.status, 200);
assert.match(await session.text(), new RegExp(email));
console.log(JSON.stringify({ result: 'passed', checks: ['login HTTP com Origin e CSRF', 'cookie opaco por realm', 'consulta de sessão', 'senha original preservada'] }));
