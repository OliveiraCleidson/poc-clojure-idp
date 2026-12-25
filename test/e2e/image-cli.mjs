import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const projectDir = new URL('../../', import.meta.url).pathname;
const imageTag = process.argv[process.argv.indexOf('--image') + 1] || 'poc-clojure-idp:local';
const realmId = process.env.POC_TEST_REALM_ID;
const email = 'image-fixture@example.test';
const password = 'Synthetic-image-pass-2026!';
const command = ['docker', 'run', '--rm', '--interactive', '--tty', '--label', process.env.POC_TEST_LABEL, '--network', process.env.POC_TEST_NETWORK, '--read-only',
  '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m', '--memory=512m', '--cpus=1',
  '--env-file', process.env.POC_TEST_ENV_FILE, imageTag,
  'user', 'provision', realmId, email];
const run = secret => spawnSync('python3', ['test/e2e/pty_cli.py', ...command], {
  cwd: projectDir,
  input: `${secret}\n${secret}\n`,
  encoding: 'utf8',
  timeout: 30000,
});
const assertNoEcho = result => {
  const output = `${result.stdout || ''}${result.stderr || ''}`;
  assert.ok(!output.includes('__PTY_ECHO_LEAK__'), 'TTY ecoou a senha sintética');
  return output;
};
const accountId = output => output.match(/"data":\{"id":"([0-9a-f-]{36})"\}/)?.[1];
const first = run(password);
assert.equal(first.status, 0, 'provisionamento em TTY da imagem deve passar');
const firstId = accountId(assertNoEcho(first));
assert.ok(firstId, 'provisionamento devolve o ID da conta');
const second = run('Synthetic-image-reset-2026!');
assert.equal(second.status, 0, 'provisionamento repetido da imagem deve ser idempotente');
assert.equal(accountId(assertNoEcho(second)), firstId, 'repetição devolve a mesma conta');
console.log(JSON.stringify({ result: 'passed', checks: ['provisionamento em TTY', 'repetição com outra senha devolve o mesmo ID'] }));
