import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { assertSafeTestTarget, roleEnv } from './test-target.mjs';

const cwd = new URL('../../', import.meta.url).pathname;
const env = { ...process.env };
assertSafeTestTarget(env);
const adminEnv = roleEnv(env, 'ADMIN');
const runtimeEnv = roleEnv(env, 'RUNTIME');
const canonical = new URL(env.POC_IDP_TEST_DATABASE_URL.replace(/^jdbc:/, ''));
const dbName = canonical.pathname.slice(1);
const psqlEnv = { PATH: env.PATH, HOME: env.HOME || cwd, PGPASSWORD: env.IDP_RUNTIME_DATABASE_PASSWORD };
const psqlArgs = ['-X', '-q', '-h', '127.0.0.1', '-p', canonical.port, '-U', env.IDP_RUNTIME_DATABASE_USER, '-d', dbName, '-v', 'ON_ERROR_STOP=1'];
const email = `drain-${Date.now()}@example.test`;
const password = 'Synthetic-drain-pass-2026!';
const REFUSED = ['connection_closed', 503];
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const exited = child => child.exitCode !== null || child.signalCode !== null;

function freePort() {
  return new Promise(resolve => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

function cli(...args) {
  const result = spawnSync('clojure', ['-M', '-m', 'poc-idp.cli', ...args], { cwd, env: adminEnv, encoding: 'utf8', timeout: 120000 });
  assert.equal(result.status, 0, 'CLI sintética para teste de drenagem');
  return JSON.parse(result.stdout).data;
}

function sql(query) {
  const result = spawnSync('psql', [...psqlArgs, '-tA', '-c', query], { cwd, env: psqlEnv, encoding: 'utf8', timeout: 15000 });
  assert.equal(result.status, 0, 'consulta local do papel runtime falhou');
  return Number(result.stdout.trim());
}

// Lock liberado pelo teste, e não por tempo: a espera precisa ficar abaixo do lock_timeout do produto.
function holdLock(realmId) {
  const holder = spawn('psql', psqlArgs, { cwd, env: psqlEnv, stdio: ['pipe', 'ignore', 'ignore'] });
  holder.done = new Promise(resolve => holder.once('exit', resolve));
  holder.stdin.write(`BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('${realmId}', 0));\n`);
  holder.release = () => holder.stdin.end('COMMIT;\n');
  return holder;
}

function hasRealmAdvisoryLock(realmId, granted) {
  return sql(`WITH key AS (SELECT hashtextextended('${realmId}', 0) AS value) SELECT count(*) FROM pg_locks, key WHERE locktype = 'advisory' AND granted = ${granted} AND objsubid = 1 AND classid = ((key.value >> 32) & 4294967295)::oid AND objid = (key.value & 4294967295)::oid`) > 0;
}

// agent=false abre conexão nova; um Agent keepAlive com um socket reutiliza a conexão aberta antes do SIGTERM.
function send(agent, port, path, { method = 'GET', headers = {}, body, timeout = 15000 } = {}) {
  return new Promise(resolve => {
    let timedOut = false;
    const closed = () => resolve({ status: timedOut ? 'timeout' : 'connection_closed', headers: {}, text: '' });
    const request = http.request({ host: '127.0.0.1', port, path, method, headers, agent, timeout }, response => {
      let text = '';
      response.on('data', chunk => { text += chunk; });
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, text }));
      response.on('error', closed);
    });
    request.on('timeout', () => { timedOut = true; request.destroy(); });
    request.on('error', closed);
    request.end(body);
  });
}

async function startServer(port, logs) {
  const child = spawn('clojure', ['-M', '-m', 'poc-idp.cli', 'serve'], {
    cwd,
    env: { ...runtimeEnv, IDP_PUBLIC_ORIGIN: `http://127.0.0.1:${port}`, IDP_HTTP_HOST: '127.0.0.1', IDP_HTTP_PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const streams = [[], []];
  [child.stdout, child.stderr].forEach((stream, index) => stream.on('data', chunk => streams[index].push(chunk)));
  logs.push(...streams);
  for (let attempt = 0; attempt < 200 && !exited(child); attempt++) {
    if ((await send(false, port, '/api/health/ready')).status === 200) return child;
    await sleep(100);
  }
  child.kill('SIGKILL');
  throw new Error('web não ficou pronto para o teste de drenagem');
}

async function loginForm(agent, port, realmId, account) {
  const path = `/realms/${realmId}/login`;
  const page = await send(agent, port, path);
  const cookie = page.headers['set-cookie']?.[0].split(';', 1)[0];
  assert.ok(cookie, 'página de login entrega o cookie CSRF');
  const csrf = cookie.slice(cookie.indexOf('=') + 1);
  return [path, {
    method: 'POST',
    headers: { Origin: `http://127.0.0.1:${port}`, Cookie: cookie, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ csrf, email: account, password }).toString(),
  }];
}

// Barreira fora do SQL, sem endpoint de teste: o Jetty só responde "100 Continue" quando o handler começa a ler
// o corpo. Os bytes seguem a conta-gotas (conexão ativa) até o teste liberar o restante.
function heldRequest(port, path, options) {
  const body = Buffer.from(`${options.body}&pad=${'x'.repeat(200)}`);
  let sent = body.length - 200;
  let timer;
  const request = http.request({ host: '127.0.0.1', port, path, method: 'POST', agent: false,
    headers: { ...options.headers, Expect: '100-continue', 'Content-Length': body.length } });
  const held = { settled: undefined };
  held.response = new Promise(resolve => {
    const finish = value => { clearInterval(timer); held.settled ||= { ...value, at: Date.now() }; resolve(held.settled); };
    const closed = () => finish({ status: 'connection_closed', headers: {} });
    request.on('response', response => {
      response.resume();
      response.on('end', () => finish({ status: response.statusCode, headers: response.headers }));
      response.on('error', closed);
    });
    request.on('error', closed);
  });
  held.admitted = new Promise((resolve, reject) => {
    const limit = setTimeout(() => reject(new Error('servidor não pediu o corpo (100 Continue) em 10 s')), 10000);
    request.once('continue', () => {
      clearTimeout(limit);
      request.write(body.subarray(0, sent));
      timer = setInterval(() => { if (sent < body.length - 1) request.write(body.subarray(sent, ++sent)); }, 200);
      resolve();
    });
  });
  held.release = () => { clearInterval(timer); request.end(body.subarray(sent)); };
  held.destroy = () => { clearInterval(timer); request.destroy(); };
  request.flushHeaders();
  return held;
}

const sessionPair = (response, realmId) =>
  response.headers['set-cookie']?.find(value => value.startsWith(`idp_session_${realmId}=`))?.split(';', 1)[0];
const sessions = realmId => sql(`SELECT count(*) FROM realm_sessions WHERE realm_id = '${realmId}'`);

// mode: 'sql' (espera curta confirmada no PostgreSQL), 'control' (mesma barreira, sem SIGTERM) ou 'deadline'.
async function runScenario(realmId, mode, logs, secrets) {
  const port = await freePort();
  const kaEmail = `ka-${mode}-${Date.now()}@example.test`;
  const readyAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const postAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const serverLogs = [];
  secrets.push(kaEmail);
  const server = await startServer(port, serverLogs);
  let lock;
  let held;
  let second;
  try {
    assert.equal((await send(readyAgent, port, '/api/health/ready')).status, 200);
    const keepAliveLogin = await loginForm(postAgent, port, realmId, kaEmail);
    const inFlightLogin = await loginForm(false, port, realmId, email);
    const sessionsBefore = sessions(realmId);
    let request;
    let waitingSince;
    if (mode === 'sql') {
      lock = holdLock(realmId);
      for (let attempt = 0; attempt < 60 && !hasRealmAdvisoryLock(realmId, 'true'); attempt++) await sleep(50);
      assert.ok(hasRealmAdvisoryLock(realmId, 'true'), 'sessão auxiliar adquiriu o lock do realm');
      let settled;
      request = send(false, port, ...inFlightLogin).then(response => (settled = response));
      let waiting = false;
      for (let attempt = 0; attempt < 100 && !waiting; attempt++) {
        assert.equal(settled, undefined, `login terminou antes de entrar na fila (${settled?.status})`);
        waiting = hasRealmAdvisoryLock(realmId, 'false');
        if (!waiting) await sleep(25);
      }
      assert.ok(waiting, 'login não entrou na espera determinística do advisory lock');
    } else {
      held = heldRequest(port, ...inFlightLogin);
      await held.admitted;
      request = held.response;
    }
    waitingSince = Date.now();

    if (mode === 'control') {
      await sleep(8000);
      assert.equal(held.settled, undefined, `requisição retida terminou sem liberação (${held.settled?.status})`);
      held.release();
      const response = await request;
      assert.equal(response.status, 303, 'controle sem SIGTERM: a mesma barreira de 8 s conclui com sucesso');
      const session = sessionPair(response, realmId);
      secrets.push(session.split('=')[1]);
      assert.equal(sessions(realmId) - sessionsBefore, 1);
      return { mode, held_ms: response.at - waitingSince, http: response.status };
    }

    // O instante da saída vem do evento exit; nenhuma sonda é esperada além dele.
    let exitedAt;
    let started;
    const exit = new Promise(resolve => server.once('exit', code => { exitedAt = Date.now(); resolve(code); }));
    started = Date.now();
    server.kill('SIGTERM');
    await sleep(300);
    assert.equal(exitedAt, undefined, 'processo ainda drenando quando as recusas são observadas');
    // Só é prova de recusa o que respondeu com o processo vivo. Conexão recusada depois da saída é contada à parte,
    // e sonda sem resposta em 1 s não conta como recusa.
    const during = { http_503: 0, connection_refused: 0 };
    let discarded = 0;
    const probe = async (label, agent, path, options = {}) => {
      const result = await Promise.race([send(agent, port, path, { ...options, timeout: 1000 }), exit.then(() => null)]);
      if (!result || exitedAt !== undefined || result.status === 'timeout') { discarded++; return; }
      assert.ok(REFUSED.includes(result.status), `${label} admitido na drenagem (${result.status})`);
      during[result.status === 503 ? 'http_503' : 'connection_refused']++;
    };
    await probe('ready em keep-alive', readyAgent, '/api/health/ready');
    await probe('login em keep-alive', postAgent, ...keepAliveLogin);
    const sample = async () => {
      await probe('ready em conexão nova', false, '/api/health/ready');
      await probe('login em conexão nova', false, `/realms/${realmId}/login`);
    };
    await sample();
    let waitedMs;
    if (mode === 'sql') {
      waitedMs = Date.now() - waitingSince;
      assert.ok(waitedMs < 1500, `liberação tardia demais para o lock_timeout de 2 s (${waitedMs} ms)`);
      lock.release();
    }
    while (exitedAt === undefined && Date.now() - started < 8000) {
      await sample();
      await Promise.race([sleep(200), exit]);
    }
    let limit;
    await Promise.race([exit, new Promise(resolve => { limit = setTimeout(resolve, Math.max(0, started + 8000 - Date.now())); })]);
    clearTimeout(limit);
    assert.notEqual(exitedAt, undefined, 'JVM não saiu em 8 s após o SIGTERM');
    const elapsed = exitedAt - started;
    assert.ok(elapsed <= 8000, `JVM saiu ${elapsed} ms após o SIGTERM, acima de 8 s`);
    const exitCode = await exit;
    assert.ok([0, 143].includes(exitCode), `JVM encerrou com código inesperado ${exitCode}`);
    assert.ok(during.http_503 + during.connection_refused > 0, 'nenhuma recusa observada com o processo ainda vivo');

    const response = await request;
    const session = sessionPair(response, realmId);
    if (session) secrets.push(session.split('=')[1]);
    if (lock) await lock.done;
    await sleep(500);
    assert.equal(sql(`SELECT count(*) FROM login_attempts WHERE email = '${kaEmail}'`), 0, 'recusa na drenagem não executa SQL de login');
    const added = sessions(realmId) - sessionsBefore;
    const deadlineLogged = Buffer.concat(serverLogs.flat()).toString().includes('"server_drain_deadline"');
    if (mode === 'sql') {
      assert.equal(response.status, 303, 'requisição liberada dentro do prazo termina');
      assert.ok(session && session.split('=')[1], 'sessão emitida no caso curto');
      assert.equal(added, 1);
      assert.equal(deadlineLogged, false, 'caso curto não estoura a drenagem');
      second = await startServer(port, logs);
      const page = await send(false, port, `/realms/${realmId}/session`, { headers: { Cookie: session } });
      assert.equal(page.status, 200, 'sessão emitida na drenagem vale na nova instância');
      assert.ok(page.text.includes(email));
      return { mode, sql_wait_at_release_ms: waitedMs, http: response.status, shutdown_ms: elapsed, refused_while_alive: during, probes_discarded: discarded };
    }
    assert.ok(['connection_closed', 500, 503].includes(response.status), `requisição além de 5 s sem falha explícita (${response.status})`);
    assert.ok(response.at - started >= 4500, `encerramento prematuro: requisição caiu ${response.at - started} ms após o SIGTERM`);
    assert.ok(deadlineLogged, 'estouro da drenagem registrado como server_drain_deadline');
    assert.equal(session, undefined);
    assert.equal(added, 0, 'requisição abandonada não cria sessão');
    return { mode, http: response.status, dropped_after_ms: response.at - started, shutdown_ms: elapsed, refused_while_alive: during, probes_discarded: discarded };
  } finally {
    readyAgent.destroy();
    postAgent.destroy();
    held?.destroy();
    logs.push(...serverLogs);
    for (const child of [server, second, lock]) if (child && !exited(child)) child.kill('SIGKILL');
  }
}

const realmId = cli('realm', 'create', 'Realm sintético de drenagem').id;
const provision = spawnSync('python3', ['test/e2e/pty_cli.py', 'clojure', '-M', '-m', 'poc-idp.cli', 'user', 'provision', realmId, email], {
  cwd, env: adminEnv, input: `${password}\n${password}\n`, encoding: 'utf8', timeout: 30000,
});
assert.equal(provision.status, 0, 'provisionamento TTY para drenagem');
assert.ok(!`${provision.stdout}${provision.stderr}`.includes('__PTY_ECHO_LEAK__'), 'TTY não ecoa senha sintética');
const logs = [];
const secrets = [email, password];
const checks = [];
for (const mode of ['sql', 'control', 'deadline']) checks.push(await runScenario(realmId, mode, logs, secrets));
const lines = logs.flatMap(chunks => Buffer.concat(chunks).toString().split('\n')).filter(line => line.trim());
assert.ok(lines.length > 0, 'amostra de logs não vazia');
for (const line of lines) {
  let record;
  try { record = JSON.parse(line); } catch { assert.fail('linha de log fora de JSON'); }
  for (const field of ['timestamp', 'level', 'source', 'event', 'correlation']) assert.ok(record[field], `log sem ${field}`);
  assert.ok(!secrets.some(secret => line.includes(secret)), 'log com senha, token ou e-mail');
}
console.log(JSON.stringify({ result: 'passed', checks }));
