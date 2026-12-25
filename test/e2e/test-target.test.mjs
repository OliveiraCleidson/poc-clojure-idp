import assert from 'node:assert/strict';
import { assertSafeTestTarget, roleEnv } from './test-target.mjs';

const valid = {
  POC_IDP_TEST_DISPOSABLE: '1',
  POC_IDP_TEST_DATABASE_URL: 'jdbc:postgresql://127.0.0.1:54321/poc_idp_local_test',
};
for (const role of ['MIGRATION', 'ADMIN', 'RUNTIME']) {
  valid[`IDP_${role}_DATABASE_URL`] = valid.POC_IDP_TEST_DATABASE_URL;
  valid[`IDP_${role}_DATABASE_USER`] = `test_${role.toLowerCase()}`;
  valid[`IDP_${role}_DATABASE_PASSWORD`] = `synthetic-${role.toLowerCase()}`;
}

assertSafeTestTarget(valid);
assert.throws(() => assertSafeTestTarget({ ...valid, POC_IDP_TEST_DISPOSABLE: undefined }), /marcador descartável/);
assert.throws(() => assertSafeTestTarget({ ...valid, IDP_ADMIN_DATABASE_URL: 'jdbc:postgresql://127.0.0.1:54321/other_test' }), /ADMIN deve apontar/);
assert.throws(() => assertSafeTestTarget({ ...valid, IDP_DATABASE_URL: 'jdbc:postgresql://127.0.0.1:54321/preexisting' }), /URL genérica conflitante/);
const scoped = roleEnv({ ...valid, IDP_DATABASE_PASSWORD: 'generic', PATH: '/bin' }, 'ADMIN');
assert.deepEqual(Object.keys(scoped).filter(key => /_DATABASE_/.test(key) && key.startsWith('IDP_')).sort(),
  ['IDP_ADMIN_DATABASE_PASSWORD', 'IDP_ADMIN_DATABASE_URL', 'IDP_ADMIN_DATABASE_USER']);
assert.equal(scoped.PATH, '/bin');
console.log(JSON.stringify({ result: 'passed', checks: ['destino válido', 'marcador ausente recusado sem subprocesso', 'URL por papel conflitante recusada sem subprocesso', 'override genérico recusado sem subprocesso', 'ambiente filho limitado ao papel pedido'] }));
