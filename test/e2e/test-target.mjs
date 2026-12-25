import assert from 'node:assert/strict';

export function assertSafeTestTarget(env) {
  const canonical = env.POC_IDP_TEST_DATABASE_URL;
  assert.equal(env.POC_IDP_TEST_DISPOSABLE, '1', 'marcador descartável obrigatório');
  assert.ok(canonical, 'URL canônica de teste obrigatória');
  assert.match(canonical, /^jdbc:postgresql:\/\/(?:127\.0\.0\.1|localhost):[1-9][0-9]{0,4}\/poc_idp_[a-z0-9_]+_test$/, 'URL precisa ser canônica, loopback e sem opções JDBC');
  if (env.IDP_DATABASE_URL) assert.equal(env.IDP_DATABASE_URL, canonical, 'URL genérica conflitante');
  for (const role of ['MIGRATION', 'ADMIN', 'RUNTIME']) {
    assert.equal(env[`IDP_${role}_DATABASE_URL`], canonical, `${role} deve apontar para o mesmo banco descartável`);
    assert.ok(env[`IDP_${role}_DATABASE_USER`], `${role} user obrigatório`);
    assert.ok(env[`IDP_${role}_DATABASE_PASSWORD`], `${role} password obrigatório`);
  }
  assert.equal(new Set(['MIGRATION', 'ADMIN', 'RUNTIME'].map(role => env[`IDP_${role}_DATABASE_USER`])).size, 3);
  assert.equal(new Set(['MIGRATION', 'ADMIN', 'RUNTIME'].map(role => env[`IDP_${role}_DATABASE_PASSWORD`])).size, 3);
}

// Ambiente de um processo filho: somente as variáveis de banco dos papéis pedidos.
export function roleEnv(env, ...roles) {
  return Object.fromEntries(Object.entries(env).filter(([key]) => {
    const match = key.match(/^IDP_(?:(MIGRATION|ADMIN|RUNTIME)_)?DATABASE_/);
    return !match || roles.includes(match[1]);
  }));
}
