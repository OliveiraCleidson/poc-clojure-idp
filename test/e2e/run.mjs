import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertSafeTestTarget, roleEnv } from './test-target.mjs';

const depsDir = process.env.E2E_DEPS_DIR || path.dirname(fileURLToPath(import.meta.url));
const { chromium } = createRequire(path.join(depsDir, 'package.json'))('playwright-core');

const projectRoot = new URL('../../', import.meta.url).pathname;
const originHost = '127.0.0.1';
const chromePath = process.env.CHROMIUM_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const env = { ...process.env };
const adminEnv = roleEnv(env, 'ADMIN');
const runtimeEnv = roleEnv(env, 'RUNTIME');

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: projectRoot, env: adminEnv, encoding: 'utf8', timeout: 120000, ...options });
  if (result.error) throw result.error;
  return { status: result.status, stdout: result.stdout || '', stderr: result.stderr || '' };
}

function runOk(command, args, options = {}) {
  const result = run(command, args, options);
  assert.equal(result.status, 0, `${command} ${args.join(' ')} falhou com código ${result.status}`);
  return result.stdout;
}

async function freePort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, originHost, resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

async function startServer(port) {
  const child = spawn('clojure', ['-M', '-m', 'poc-idp.cli', 'serve'], {
    cwd: projectRoot,
    env: { ...runtimeEnv, IDP_PUBLIC_ORIGIN: `http://${originHost}:${port}`, IDP_HTTP_HOST: originHost, IDP_HTTP_PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const streams = { stdout: '', stderr: '' };
  child.stdout.on('data', chunk => { streams.stdout += chunk.toString(); });
  child.stderr.on('data', chunk => { streams.stderr += chunk.toString(); });
  const logs = () => `${streams.stdout}\n${streams.stderr}`;
  for (let attempt = 0; attempt < 100; attempt++) {
    if (exited(child)) throw new Error(`servidor encerrou antes da prontidão (código ${child.exitCode})`);
    try {
      const response = await fetch(`http://${originHost}:${port}/api/health/ready`, { signal: AbortSignal.timeout(2000) });
      if (response.status === 200) return { child, logs };
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  child.kill('SIGKILL');
  throw new Error('servidor não ficou pronto no prazo');
}

function exited(child) {
  return child.exitCode !== null || child.signalCode !== null;
}

async function stopServer(child) {
  if (exited(child)) return;
  const done = new Promise(resolve => child.once('exit', resolve));
  child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
  await done;
  clearTimeout(timer);
  assert.notEqual(child.signalCode, 'SIGKILL', 'servidor não encerrou após SIGTERM');
}

function cli(...args) {
  const result = run('clojure', ['-M', '-m', 'poc-idp.cli', ...args]);
  let parsed;
  try { parsed = JSON.parse(result.stdout || result.stderr); } catch { throw new Error('CLI não retornou JSON'); }
  return { ...result, json: parsed };
}

function provisionViaTty(realmId, email, password) {
  const result = spawnSync('python3', ['test/e2e/pty_cli.py', 'clojure', '-M', '-m', 'poc-idp.cli', 'user', 'provision', realmId, email], {
    cwd: projectRoot,
    env: adminEnv,
    input: `${password}\n${password}\n`,
    encoding: 'utf8',
    timeout: 30000,
  });
  const output = `${result.stdout || ''}${result.stderr || ''}`;
  assert.ok(!output.includes('__PTY_ECHO_LEAK__'), 'TTY ecoou a senha sintética');
  return { status: result.status, output, error: result.error?.message };
}

assertSafeTestTarget(env);
const fixture = JSON.parse(runOk('clojure', ['-M:fixtures', '-m', 'poc-idp.browser-fixture'], { env }));
const { realm_a: realmA, realm_b: realmB, email } = fixture;
const passwordA = 'Synthetic-browser-A-pass-2026!';
const passwordB = 'Synthetic-browser-B-pass-2026!';
const attemptedReset = 'Synthetic-reset-attempt-2026!';
const invalidPassword = 'Definitely-not-valid-2026!';
const ttyEmail = 'tty-new-account@example.test';
const ttyPassword = 'Synthetic-tty-first-pass-2026!';
const logs = [];
const secrets = [passwordA, passwordB, attemptedReset, invalidPassword, ttyPassword, email, ttyEmail];
let serverProcess;
let browser;
try {
  const accountId = output => output.match(/"data":\{"id":"([0-9a-f-]{36})"\}/)?.[1];
  const firstProvision = provisionViaTty(realmA, ttyEmail, ttyPassword);
  assert.equal(firstProvision.status, 0, `CLI válida deve provisionar via TTY: ${firstProvision.output} ${firstProvision.error || ''}`);
  const secondProvision = provisionViaTty(realmA, ttyEmail, attemptedReset);
  assert.equal(secondProvision.status, 0, `CLI repetida deve ser idempotente: ${secondProvision.output} ${secondProvision.error || ''}`);
  assert.ok(accountId(firstProvision.output), 'provisionamento devolve o ID da conta');
  assert.equal(accountId(secondProvision.output), accountId(firstProvision.output), 'repetição devolve a mesma conta');
  const invalidCli = cli('user', 'x', 'provision', realmA, email);
  assert.equal(invalidCli.status, 2);
  assert.equal(invalidCli.json.error.code, 'usage_error');
  const emptyPassword = provisionViaTty(realmA, email, '');
  assert.equal(emptyPassword.status, 3);
  assert.match(emptyPassword.output, /invalid_password/);
  for (const invalidEmail of ['sem-arroba', 'bad@', 'pessoa@under_score.example.test', 'a b@example.test', `${'x'.repeat(65)}@example.test`]) {
    const invalid = cli('user', 'provision', realmA, invalidEmail);
    assert.equal(invalid.status, 3, `e-mail inválido ${invalidEmail} deve falhar antes do TTY`);
    assert.equal(invalid.json.error.code, 'invalid_email');
  }

  const port = await freePort();
  let running = await startServer(port);
  serverProcess = running.child;
  const base = `http://${originHost}:${port}`;
  const urlA = `${base}/realms/${realmA}`;
  const urlB = `${base}/realms/${realmB}`;
  browser = await chromium.launch({ headless: true, executablePath: chromePath, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  const context = await browser.newContext();
  const page = await context.newPage();
  const browserDiagnostics = [];
  const browserNetwork = [];
  page.on('pageerror', error => browserDiagnostics.push(`${error.name}: ${error.message}`));
  page.on('console', message => {
    if (message.type() === 'error') browserDiagnostics.push(`console: ${message.text()}`);
  });
  page.on('request', request => browserNetwork.push(`${request.method()} ${new URL(request.url()).pathname}`));
  page.on('response', response => browserNetwork.push(`response ${response.status()} ${new URL(response.url()).pathname}`));

  await page.goto(`${urlA}/login`);
  await page.waitForFunction(() => performance.getEntriesByType('resource').some(entry => entry.name.endsWith('/assets/login.js')));
  assert.equal(await page.locator('html').getAttribute('lang'), 'pt-BR');
  assert.equal(await page.locator('main').innerText().then(text => text.includes('email:')), false);
  assert.match(await page.locator('h1').innerText(), /Realm A/);
  await page.getByLabel('E-mail').fill(`${'x'.repeat(65)}@example.test`);
  await page.getByLabel('Senha').fill(passwordA);
  await page.getByRole('button', { name: 'Entrar' }).click();
  assert.match(await page.getByLabel('E-mail').evaluate(input => input.validationMessage), /e-mail válido/i);
  assert.equal(page.url(), `${urlA}/login`, 'browser recusa o mesmo e-mail que CLI e servidor rejeitam');
  await page.getByLabel('E-mail').fill(email);
  await page.getByLabel('Senha').fill(invalidPassword);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('alert').innerText(), 'E-mail ou senha inválidos.', running.logs());

  const csrfA = (await context.cookies(`${urlA}/login`)).find(cookie => cookie.name === `idp_csrf_${realmA}`);
  assert.ok(csrfA);
  const wrongOrigin = await context.request.post(`${urlA}/login`, {
    headers: { Origin: 'http://evil.example', Cookie: `${csrfA.name}=${csrfA.value}` },
    form: { csrf: csrfA.value, email, password: passwordA },
  });
  assert.equal(wrongOrigin.status(), 403);
  const validForm = { csrf: csrfA.value, email, password: passwordA };
  const csrfHeader = `${csrfA.name}=${csrfA.value}`;
  for (const [label, headers, form] of [
    ['Origin ausente', {}, validForm],
    ['Origin null', { Origin: 'null' }, validForm],
    ['CSRF incorreto', { Origin: base }, { ...validForm, csrf: 'incorreto' }],
    ['CSRF ausente', { Origin: base }, { email, password: passwordA }],
  ]) {
    const refused = await context.request.post(`${urlA}/login`, {
      headers: { ...headers, Cookie: csrfHeader }, form, maxRedirects: 0,
    });
    assert.equal(refused.status(), 403, `login com ${label}`);
  }

  for (const [password, expected] of [[ttyPassword, 303], [attemptedReset, 401]]) {
    const isolated = await browser.newContext();
    const tty = await isolated.newPage();
    await tty.goto(`${urlA}/login`);
    const csrfTty = (await isolated.cookies(`${urlA}/login`)).find(cookie => cookie.name === `idp_csrf_${realmA}`);
    const response = await isolated.request.post(`${urlA}/login`, {
      headers: { Origin: base }, form: { csrf: csrfTty.value, email: ttyEmail, password }, maxRedirects: 0,
    });
    assert.equal(response.status(), expected, 'repetir o provisionamento não redefine a senha');
    await isolated.close();
  }

  await page.goto(`${urlA}/login`);
  await page.getByLabel('E-mail').fill(email);
  await page.getByLabel('Senha').fill(passwordA);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.waitForTimeout(1000);
  assert.equal(page.url(), `${urlA}/session`, `login A não navegou; body=${await page.locator('body').innerText()} errors=${browserDiagnostics.join(';')} network=${browserNetwork.join(';')} logs=${running.logs()}`);
  assert.match(await page.locator('main').innerText(), new RegExp(email));
  let cookies = await context.cookies(`${urlA}/session`);
  const sessionCookieA = cookies.find(cookie => cookie.name === `idp_session_${realmA}`);
  assert.ok(sessionCookieA && sessionCookieA.httpOnly && sessionCookieA.sameSite === 'Lax');
  assert.equal(sessionCookieA.secure, false);
  assert.equal(sessionCookieA.path, `/realms/${realmA}/`);

  await page.goto(`${urlB}/login`);
  await page.getByLabel('E-mail').fill(email);
  await page.getByLabel('Senha').fill(passwordA);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('alert').innerText(), 'E-mail ou senha inválidos.', running.logs());
  await page.goto(`${urlB}/login`);
  await page.getByLabel('E-mail').fill(email);
  await page.getByLabel('Senha').fill(passwordB);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.waitForURL(`${urlB}/session`);
  await page.goto(`${urlA}/session`);
  assert.match(await page.locator('main').innerText(), new RegExp(email));

  assert.ok(sessionCookieA.value, 'token de A não vazio');
  secrets.push(sessionCookieA.value);
  for (const [url, name, expected] of [[urlA, `idp_session_${realmA}`, 200], [urlB, `idp_session_${realmB}`, 303]]) {
    const replay = await context.request.get(`${url}/session`, {
      headers: { Cookie: `${name}=${sessionCookieA.value}` }, maxRedirects: 0,
    });
    assert.equal(replay.status(), expected, 'token de A vale em A e é recusado em B');
  }

  cookies = await context.cookies(`${urlA}/session`);
  const csrf = cookies.find(cookie => cookie.name === `idp_csrf_${realmA}`);
  const session = cookies.find(cookie => cookie.name === `idp_session_${realmA}`);
  const wrongLogoutOrigin = await context.request.post(`${urlA}/logout`, {
    headers: { Origin: 'http://evil.example', Cookie: `${csrf.name}=${csrf.value}; ${session.name}=${session.value}` },
    form: { csrf: csrf.value },
  });
  assert.equal(wrongLogoutOrigin.status(), 403);
  const wrongLogoutCsrf = await context.request.post(`${urlA}/logout`, {
    headers: { Origin: base, Cookie: `${csrf.name}=${csrf.value}; ${session.name}=${session.value}` },
    form: { csrf: 'incorreto' },
    maxRedirects: 0,
  });
  assert.equal(wrongLogoutCsrf.status(), 403);
  await page.reload();
  assert.equal(page.url(), `${urlA}/session`, 'logout recusado não encerra a sessão');
  await page.getByRole('button', { name: 'Sair' }).click();
  await page.waitForURL(`${urlA}/login`);
  await page.goto(`${urlB}/session`);
  assert.match(await page.locator('main').innerText(), new RegExp(email));

  await page.goto(`${urlA}/login`);
  await page.getByLabel('E-mail').fill(email);
  await page.getByLabel('Senha').fill(passwordA);
  await page.getByRole('button', { name: 'Entrar' }).click();
  await page.waitForURL(`${urlA}/session`);
  const preDeactivation = (await context.cookies(`${urlA}/session`)).find(cookie => cookie.name === `idp_session_${realmA}`);
  assert.ok(preDeactivation, 'A deve ter sessão válida imediatamente antes da desativação');
  secrets.push(preDeactivation.value);

  const deactivated = cli('realm', 'deactivate', realmA);
  assert.equal(deactivated.status, 0, JSON.stringify(deactivated.json));
  await page.goto(`${urlB}/session`);
  assert.match(await page.locator('main').innerText(), new RegExp(email), 'sessão B continua válida enquanto A está desativado');
  await page.goto(`${urlA}/login`);
  assert.match(await page.getByRole('alert').innerText(), /inativo/);
  assert.equal(cli('realm', 'activate', realmA).status, 0);
  const staleSession = await context.request.get(`${urlA}/session`, {
    headers: { Cookie: `${preDeactivation.name}=${preDeactivation.value}` },
    maxRedirects: 0,
  });
  assert.equal(staleSession.status(), 303, 'sessão anterior deve permanecer revogada após reativação');
  await page.goto(`${urlA}/session`);
  await page.waitForURL(`${urlA}/login`);
  await page.goto(`${urlB}/session`);
  assert.match(await page.locator('main').innerText(), new RegExp(email));

  await stopServer(serverProcess);
  serverProcess = undefined;
  logs.push(running.logs());
  running = await startServer(port);
  serverProcess = running.child;
  await page.goto(`${urlB}/session`);
  assert.match(await page.locator('main').innerText(), new RegExp(email));
  await page.goto(`${urlA}/session`);
  await page.waitForURL(`${urlA}/login`);
  await stopServer(serverProcess);
  serverProcess = undefined;
  logs.push(running.logs());
  const lines = logs.join('\n').split('\n').filter(line => line.trim());
  assert.ok(lines.length > 0, 'amostra de logs não vazia');
  for (const line of lines) {
    let record;
    try { record = JSON.parse(line); } catch { assert.fail('linha de log fora de JSON'); }
    for (const field of ['timestamp', 'level', 'source', 'event', 'correlation']) assert.ok(record[field], `log sem ${field}`);
    assert.ok(!secrets.some(secret => line.includes(secret)), 'log com senha, token ou e-mail');
  }
  console.log(JSON.stringify({ result: 'passed', browser: 'Chromium headless', checks: [
    'PT-BR e erro genérico', 'Origin correta e incorreta', 'login e sessão em dois realms no mesmo contexto',
    'cookies por realm', 'logout com CSRF', 'desativação e reativação sem ressuscitar sessão',
    'sessão B preservada após restart', 'CLI provision em TTY preserva ID e senha', 'sintaxe inválida',
    'recusas de Origin e CSRF', 'token de A recusado em B', 'logs JSON sem segredos',
  ] }));
  await context.close();
} finally {
  if (browser) await browser.close();
  if (serverProcess) await stopServer(serverProcess);
}
