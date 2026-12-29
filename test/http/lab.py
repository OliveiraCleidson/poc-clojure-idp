"""Ambiente descartável do ensaio de réplicas: PostgreSQL, webs da imagem, navegador HTTP e barreiras SQL.

Só a biblioteca padrão. Segredos sintéticos ficam em memória e no ambiente dos processos; todo texto
que sai daqui (tela e arquivos) passa por `Report.scrub`. Só consulta e age sobre recursos com o rótulo desta
rodada, com identidade conferida. Saída de erro do Docker não é repassada: pode citar recursos de outros projetos.
"""
import collections
import datetime
import hashlib
import html
import http.client
import json
import os
import queue
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

LABEL = "idp.replicas"
VOLUME_LABEL = LABEL + ".volume"
RUN_ID = re.compile(r"r[0-9a-f]{32}")
DOCKER_ID = re.compile(r"[0-9a-f]{64}")  # IDs de rede e nomes de volume gerados pelo Docker
# Origem lógica única: URL, Host, Origin e cookies não mudam; só o destino TCP alterna (como curl --connect-to).
ORIGIN_HOST = "idp.replicas.test:8080"
ORIGIN = "http://" + ORIGIN_HOST
WEB_LIMITS = ["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--memory=512m", "--cpus=1"]


PHASES = ("preparo", "roteiro", "cli", "sql", "docker", "barreira", "controle", "identidade")
CLI_COMMANDS = ("migrate", "user grant-admin", "user revoke-admin", "realm list")
# códigos de `command_failed` que a CLI do produto emite (cli.clj, error-info)
CLI_CODES = ("account_unavailable", "authentication_overloaded", "configuration_error", "database_access_policy_error",
             "database_credentials_error", "database_error", "database_permission_error", "database_schema_error",
             "database_tls_error", "database_unavailable", "invalid_email", "invalid_name", "invalid_password",
             "invalid_uuid", "not_found", "operator_required", "realm_unavailable", "usage_error")
SQLSTATE_CODE = re.compile(r"[0-9A-Z]{5}")
CLOSE_S = 180  # prazo reservado ao fechamento, fora do prazo da jornada
PG_DATA = "/var/lib/postgresql/data"
CORRELATION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SOURCE = "poc-idp.http"
# categorias do log que podem sair da rodada; qualquer outro valor vira "outro"
EVENTS = ("http_request", "database_failure", "internal_error", "delegated_write_refused")
REASONS = ("database-unavailable", "database-credentials", "database-access-policy", "database-permission",
           "database-schema", "database-tls", "database")
# resposta exata do 503 no adaptador Jetty do produto, como no ensaio comparativo (o Jetty tira o espaço)
UNAVAILABLE = "Serviço temporariamente indisponível."
UNAVAILABLE_HEADERS = {"content-type": "text/plain;charset=utf-8", "cache-control": "no-store"}
TRANSPORT = {"x-correlation-id": CORRELATION,
             "date": re.compile(r"[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT"),
             "connection": re.compile("close"), "transfer-encoding": re.compile("chunked"),
             "content-length": re.compile(r"\d{1,6}"), "server": re.compile(r"Jetty\(11\.0\.\d{1,3}\)")}
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")
HIDDEN = ("25P03", "Rollback failed", "idle-in-transaction", "Exception")


class Abort(Exception):
    """Preparo falhou: a rodada não vale. A mensagem fica em memória; para fora sai só o que `describe` projeta."""

    def __init__(self, message, phase="preparo", code=None, command=None, status=None):
        super().__init__(message)
        self.phase, self.code, self.command, self.status = phase, code, command, status


def describe(error):
    """Única forma de uma exceção chegar a tela, log ou derivado: fase, tipo, código e local, sem a mensagem."""
    ours = isinstance(error, Abort)
    phase, code = (error.phase, error.code) if ours else ("roteiro", None)
    known = type(code) is int and -255 <= code <= 255 or isinstance(code, str) and (
        code in CLI_CODES or code == "outro" or SQLSTATE_CODE.fullmatch(code) is not None)
    text = f"fase={phase if phase in PHASES else 'outra'} tipo={type(error).__name__}"
    if ours and phase == "cli":
        text += f" comando={error.command if error.command in CLI_COMMANDS else 'outro'}"
        text += f" saida={error.status if type(error.status) is int else 'ausente'}"
    frames = traceback.extract_tb(error.__traceback__)
    place = f"{os.path.basename(frames[-1].filename)}:{frames[-1].lineno}" if frames else "desconhecido"
    return f"{text} codigo={code if known else 'ausente'} em {place}"


def quiet_tracebacks():
    """Exceção não tratada, em qualquer thread, sai só pela projeção: o traceback padrão traz a mensagem."""
    def show(error):
        print(f"FAIL erro não tratado: {describe(error)}", file=sys.stderr, flush=True)

    sys.excepthook = lambda kind, error, trace: show(error.with_traceback(trace))
    threading.excepthook = lambda found: show(found.exc_value.with_traceback(found.exc_traceback))


def cli_error_code(output):
    """Código do `command_failed` se estiver na lista; "outro" se houver um desconhecido; None sem o evento."""
    found = None
    for line in output.splitlines():
        try:
            record = json.loads(line)
            if record["event"] != "command_failed":
                continue
            code = record["error"]["code"]
        except (ValueError, TypeError, KeyError):
            continue
        found = code if isinstance(code, str) and code in CLI_CODES else "outro"
    return found


class Report:
    def __init__(self):
        self.passed = self.failed = self.invalid = 0
        self.verdicts = collections.Counter()  # (caso, veredito): única fonte do resumo derivado
        self.phases = []  # fases concluídas do percurso normal, na ordem
        self._secrets = set()
        self.lost = False  # a tela (o tee do shell) deixou de aceitar linhas
        self._t0 = time.monotonic()
        self._lock = threading.Lock()

    def secret(self, value):
        if value:
            self._secrets.add(value)
        return value

    def secrets_in(self, text):
        """Quantidade de valores sensíveis conhecidos presentes no texto."""
        return sum(value in text for value in self._secrets)

    def scrub(self, text):
        for value in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(value, "[redacted]")
        return re.sub(r"\$argon2id\$[^\s'\"]+", "[hash]", text)

    def _line(self, kind, tag, text):
        with self._lock:
            try:
                print(self.scrub(f"[{time.monotonic() - self._t0:7.1f}s] {kind:<7} {tag:<4} {text}"), flush=True)
            except (OSError, ValueError):  # a limpeza não para porque a saída quebrou; a rodada reprova no fim
                self.lost = True

    def check(self, tag, label, ok, detail=""):
        self.passed += bool(ok)
        self.failed += not ok
        self.verdicts[tag, "PASS" if ok else "FAIL"] += 1
        self._line("PASS" if ok else "FAIL", tag, f"{label}{f' | {detail}' if detail != '' else ''}")
        return bool(ok)

    def equal(self, tag, label, want, got):
        return self.check(tag, label, want == got, got if want == got else f"esperado {want!r}, obtido {got!r}")

    def obs(self, tag, text):
        """Caracterização: medida registrada, sem veredito."""
        self._line("OBS", tag, text)

    def info(self, tag, text):
        self._line("INFO", tag, text)

    def invalidate(self, tag, text):
        """A condição do caso não foi obtida: não conta como êxito."""
        self.invalid += 1
        self.verdicts[tag, "INVALID"] += 1
        self._line("INVALID", tag, text)

    def summary(self):
        """Só contagens por caso: nenhum rótulo, detalhe ou linha de veredito."""
        cases = {}
        for (tag, verdict), count in self.verdicts.items():
            cases.setdefault(tag, {"PASS": 0, "FAIL": 0, "INVALID": 0})[verdict] = count
        return {"PASS": self.passed, "FAIL": self.failed, "INVALID": self.invalid, "casos": cases,
                "percurso": list(self.phases)}


def unique(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("chave repetida")  # o último valor esconderia o primeiro
    return dict(pairs)


def parsed(line):
    """Objeto JSON sem chave repetida, ou None."""
    try:
        record = json.loads(line, object_pairs_hook=unique)
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


def exact_record(record, expected):
    """Mesmas chaves, tipos e valores, em qualquer ordem; o horário só tem a forma conferida."""
    return (record is not None and set(record) == set(expected) | {"timestamp"}
            and isinstance(record["timestamp"], str) and TIMESTAMP.fullmatch(record["timestamp"]) is not None
            and all(type(record[key]) is type(value) and record[key] == value for key, value in expected.items()))


def single_correlation(response):
    """O UUID do único cabeçalho de correlação da resposta, ou None."""
    sent = [value for name, value in response.pairs if name.lower() == "x-correlation-id"]
    if len(sent) == 1 and sent[0] == response.correlation and CORRELATION.fullmatch(sent[0]):
        return sent[0]
    return None


def category(value, known):
    return value if value in known else None if value is None else "outro"


def sqlstates(text):
    """Só os códigos de erro da saída de um psql com VERBOSITY=sqlstate."""
    return ",".join(re.findall(r"(?:ERROR|FATAL):\s+([0-9A-Z]{5})\b", text)) or "ausente"


def run(args, stdin=None, env=None, timeout=90):
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, **(env or {})})


class Web:
    def __init__(self, slot, name, cid, db):
        self.slot, self.name, self.cid, self.db = slot, name, cid, db
        self.app = f"idp-{slot}"  # ApplicationName do pool
        self.port = self.ip = self.started_at = self.pid = None
        self.final_log = None


class Response:
    def __init__(self, web, method, path, status, headers, cookies, body, ms, pairs=None):
        self.web, self.method, self.path, self.status, self.ms = web, method, path, status, ms
        self.headers, self.set_cookies, self.body = headers, cookies, body
        # pares como vieram: `headers` fica com o último de cada nome e esconderia uma repetição
        self.pairs = pairs if pairs is not None else [*headers.items(), *[("set-cookie", c) for c in cookies]]
        self.done = time.monotonic()
        self.correlation = headers.get("x-correlation-id")

    def _tag(self, name):
        found = re.search(f"<{name}>(.*?)</{name}>", self.body)
        return html.unescape(found.group(1)) if found else None

    @property
    def identity(self):
        """(realm, e-mail) mostrados na página de sessão."""
        return (self._tag("h1"), self._tag("strong"))

    @property
    def location(self):
        return self.headers.get("location", "")


class Browser:
    """Um navegador da origem lógica: cookies em memória, respeitando Path e Max-Age=0."""

    def __init__(self, report):
        self.report, self.jar = report, {}

    def copy(self):
        other = Browser(self.report)
        other.jar = dict(self.jar)
        return other

    def header(self, path):
        return "; ".join(f"{name}={value}" for name, (value, scope) in self.jar.items() if path.startswith(scope))

    def value(self, name):
        return self.jar.get(name, ("", "/"))[0]

    def absorb(self, set_cookies):
        for raw in set_cookies:
            parts = [p.strip() for p in raw.split(";")]
            name, value = parts[0].split("=", 1)
            attributes = dict(p.split("=", 1) if "=" in p else (p, "") for p in parts[1:])
            if attributes.get("Max-Age") == "0":
                self.jar.pop(name, None)
            else:
                self.report.secret(value)
                self.jar[name] = (value, attributes.get("Path", "/"))


class Tx:
    """Sessão psql interativa dentro do PostgreSQL do ensaio, para manter travas entre passos."""

    def __init__(self, lab, db, user="postgres"):
        args = ["docker", "exec", "-i", lab.pg, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1",
                "-v", "VERBOSITY=sqlstate", "-h", "127.0.0.1", "-U", user, "-d", db]
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.lines, self.marks = queue.Queue(), 0
        threading.Thread(target=self._read, daemon=True).start()
        # limite de segurança do host: trava externa nunca sobrevive ao ensaio
        self.run("SET idle_in_transaction_session_timeout = '60s'; SET application_name = 'idp-barreira';")

    def _read(self):
        for line in self.proc.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def run(self, sql, timeout=15):
        self.marks += 1
        mark = f"__marca_{self.marks}__"
        self.proc.stdin.write(f"{sql}\nSELECT '{mark}';\n")
        self.proc.stdin.flush()
        output, end = [], time.monotonic() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.01, end - time.monotonic()))
            except queue.Empty:
                raise Abort("psql sem resposta", "sql")
            if line is None:
                codes = sqlstates("\n".join(output))
                raise Abort("psql encerrou: SQLSTATE " + codes, "sql", codes.split(",")[0])
            if line == mark:
                return output
            output.append(line)

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()


class Lab:
    def __init__(self, report, run_id, image, pg_image, root, out, keep_logs=False):
        if not RUN_ID.fullmatch(run_id):
            raise Abort("identificador de rodada inválido", "identidade")
        self.report, self.run_id, self.image, self.pg_image = report, run_id, image, pg_image
        self.root, self.out, self.keep_logs = root, out, keep_logs
        self.net, self.pg_name = f"idp-rep-net-{run_id}", f"idp-rep-pg-{run_id}"
        # só recebem valor depois de criados nesta rodada e conferidos
        self.net_id = self.volume = self.volume_nonce = self.pg = None
        self.passwords = {name: report.secret(secrets.token_hex(16))
                          for name in ("boot", "idp_migrator", "idp_admin", "idp_runtime")}
        self.webs, self.sequence = [], 0
        self.containers = []  # IDs devolvidos pelo `docker run -d` desta rodada: a única prova para agir sobre um
        self.correlated, self.misattributed, self.seen = 0, 0, set()
        self.registered = []  # (tipo, identidade) de tudo que o Docker devolveu: a ausência é provada uma a uma
        self.closing_until = None
        os.mkdir(os.path.join(out, "replicas"), 0o700)  # falha se a saída já foi usada
        os.mkdir(os.path.join(out, "cid"), 0o700)  # IDs dos contêineres auxiliares (`--cidfile`)

    # -- docker ----------------------------------------------------------------------------------

    def docker(self, *args, stdin=None, env=None, timeout=90, ok=True):
        if self.closing_until is not None:
            left = self.closing_until - time.monotonic()
            if left <= 0:
                raise Abort("prazo de fechamento esgotado", "docker")
            timeout = min(timeout, left)
        result = run(["docker", *args], stdin=stdin, env=env, timeout=timeout)
        if ok and result.returncode:
            raise Abort(f"docker {args[0]} falhou (saída {result.returncode})", "docker", result.returncode)
        return result

    def inspect(self, ref, fmt):
        return self.docker("inspect", "-f", fmt, ref).stdout.strip()

    def run_detached(self, *args, env=None):
        """`docker run -d` que registra o ID completo devolvido; sem ele não há ação sobre o contêiner."""
        cid = self.docker("run", "-d", "--pull=never", *args, env=env).stdout.strip()
        if not DOCKER_ID.fullmatch(cid):
            raise Abort("recusado: criação sem ID completo", "identidade")
        self.containers.append(cid)
        self.registered.append(("contêineres", cid))
        return cid

    def auxiliary(self, command, env, stdin=None, timeout=120, wrapper=()):
        """`docker run --rm` de `cli_args`, com o ID gravado em arquivo e a ausência provada, também se interrompido."""
        self.sequence += 1
        cidfile = os.path.join(self.out, "cid", str(self.sequence))
        command = [*command[:2], "--cidfile", cidfile, *command[2:]]
        try:
            return run([*wrapper, *command], stdin=stdin, env=env, timeout=timeout)
        finally:
            self.settle(cidfile)

    def settle(self, cidfile):
        try:
            with open(cidfile, encoding="ascii") as source:
                cid = source.read().strip()
        except (OSError, UnicodeError):
            cid = ""
        if not DOCKER_ID.fullmatch(cid):
            self.report.check("FIM", "contêiner auxiliar com ID registrado", False, "sem ID não há prova de ausência")
            return
        self.registered.append(("contêineres", cid))
        if self.absent("contêineres", cid):
            return
        self.containers.append(cid)  # o ID veio do arquivo desta criação
        try:
            self.destroy(cid)
        except Exception as error:
            self.report.info("FIM", f"auxiliar não removido: {type(error).__name__}")
        self.report.check("FIM", "contêiner auxiliar encerrado", self.absent("contêineres", cid))

    def effective_state(self, cid):
        """Estado, imagem, montagens, redes e portas como o daemon os aplica ao contêiner."""
        text = self.inspect(cid, "[{{json .State.Running}},{{json .State.StartedAt}},{{json .State.Pid}},"
                                 "{{json .Image}},{{json .Mounts}},{{json .NetworkSettings.Networks}},"
                                 "{{json .NetworkSettings.Ports}}]")
        try:
            running, started, pid, image, mounts, networks, ports = json.loads(text)
        except (ValueError, TypeError):
            raise Abort("recusado: inspeção ilegível", "identidade") from None
        return {"running": running, "started": started, "pid": pid, "image": image, "mounts": mounts or [],
                "networks": list((networks or {}).values()), "ports": ports or {}}

    def verify_effective(self, name, state, image):
        if state["image"] != image or [n.get("NetworkID") for n in state["networks"]] != [self.net_id]:
            raise Abort(f"recusado: imagem ou rede efetiva de {name} não confere", "identidade")

    def owned(self, cid):
        """O próprio ID, se esta rodada o recebeu na criação e o rótulo confere agora."""
        if cid not in self.containers:
            raise Abort("recusado: contêiner sem ID de criação nesta rodada", "identidade")
        if self.inspect(cid, '{{.Id}}|{{index .Config.Labels "%s"}}' % LABEL) != f"{cid}|{self.run_id}":
            raise Abort("recusado: contêiner não é desta rodada", "identidade")
        return cid

    def destroy(self, cid):
        """`rm -f` sem -v: volume só sai por `volume rm`, depois de conferido."""
        self.docker("rm", "-f", self.owned(cid))
        self.containers.remove(cid)

    def control(self, web, *action):
        """pause, unpause, kill, stop ou restart sobre o ID completo conferido."""
        cid = self.owned(web.cid)
        if action[0] in ("kill", "stop", "restart"):
            web.port = None  # a porta publicada deixa de valer; só outra leitura a devolve
        self.docker(*action, cid)

    # -- PostgreSQL ------------------------------------------------------------------------------

    def control_postgres(self, action):
        """stop ou start só do banco descartável desta rodada."""
        self.docker(action, self.owned(self.pg))
        if action == "start":
            self.verify_postgres()
            self.wait_postgres()

    def verify_postgres(self):
        """Imagem e rede efetivas, e o volume desta rodada, gravável, só no diretório de dados."""
        state = self.effective_state(self.pg)
        self.verify_effective("PostgreSQL", state, self.pg_image)
        mounted = [(m.get("Type"), m.get("Name"), m.get("Destination"), m.get("RW")) for m in state["mounts"]]
        if mounted != [("volume", self.volume, PG_DATA, True)]:
            raise Abort("recusado: volume fora do destino esperado", "identidade")

    def identity(self, noun, ref):
        """`id|nome|rótulos` de uma rede ou volume, como o Docker os vê agora."""
        fields = ["{{.Name}}", '{{index .Labels "%s"}}' % LABEL]
        if noun == "network":
            fields.insert(0, "{{.Id}}")
        else:
            fields.append('{{index .Labels "%s"}}' % VOLUME_LABEL)
        return self.docker(noun, "inspect", "-f", "|".join(fields), ref).stdout.strip()

    def expected_identity(self, noun, ref):
        if noun == "network":
            return f"{ref}|{self.net}|{self.run_id}"
        return f"{ref}|{self.run_id}|{self.volume_nonce}"

    def create_network(self):
        ref = self.docker("network", "create", "--label", f"{LABEL}={self.run_id}", self.net).stdout.strip()
        if DOCKER_ID.fullmatch(ref):
            self.registered.append(("redes", ref))
        if not DOCKER_ID.fullmatch(ref) or self.identity("network", ref) != self.expected_identity("network", ref):
            raise Abort("recusado: identidade da rede criada não confere", "identidade")
        self.net_id = ref

    def create_volume(self):
        """Nome gerado pelo Docker (nunca reaproveita por nome) e rótulo aleatório exclusivo deste volume."""
        self.volume_nonce = secrets.token_hex(16)
        ref = self.docker("volume", "create", "--label", f"{LABEL}={self.run_id}",
                          "--label", f"{VOLUME_LABEL}={self.volume_nonce}").stdout.strip()
        if DOCKER_ID.fullmatch(ref):
            self.registered.append(("volumes", ref))
        if not DOCKER_ID.fullmatch(ref) or self.identity("volume", ref) != self.expected_identity("volume", ref):
            raise Abort("recusado: identidade do volume criado não confere", "identidade")
        self.volume = ref

    def start_postgres(self, db):
        label = f"{LABEL}={self.run_id}"
        self.create_network()
        self.create_volume()
        cid = self.run_detached("--name", self.pg_name, "--label", label, "--network", self.net_id,
                                "-v", f"{self.volume}:{PG_DATA}",
                                "--memory=512m", "--cpus=1", "-e", "POSTGRES_PASSWORD", "-e", f"POSTGRES_DB={db}",
                                self.pg_image, "-c", "log_line_prefix=%m [%p] %a ",
                                env={"POSTGRES_PASSWORD": self.passwords["boot"]})
        self.pg = self.owned(cid)
        self.verify_postgres()
        self.wait_postgres()

    def wait_postgres(self):
        for _ in range(90):
            # -h 127.0.0.1 evita aceitar o servidor temporário do initdb
            if self.docker("exec", self.pg, "pg_isready", "-q", "-h", "127.0.0.1", ok=False).returncode == 0:
                return
            time.sleep(0.5)
        raise Abort("PostgreSQL não ficou disponível")

    def sql(self, script, db, single=False):
        flags = ["-1"] if single else []
        result = self.docker("exec", "-i", self.pg, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", *flags,
                             "-v", "VERBOSITY=sqlstate", "-U", "postgres", "-d", db, "-f", "-", stdin=script, ok=False)
        if result.returncode:
            codes = sqlstates(result.stderr)
            raise Abort(f"SQL falhou: saída {result.returncode}, SQLSTATE {codes}", "sql", codes.split(",")[0])
        return result.stdout.strip()

    def pool_pids(self, app, db):
        return set(self.sql("SELECT pid FROM pg_stat_activity WHERE "
                            f"datname = '{db}' AND application_name = '{app}';", db).split())

    def server_log(self):
        result = self.docker("logs", self.pg)
        return (result.stdout + result.stderr).splitlines()

    def server_event(self, pid, needle):
        """Instante (epoch) da primeira linha do log do PostgreSQL com o PID e o texto, ou None."""
        for line in self.server_log():
            if f"[{pid}]" in line and needle in line and line[24:27] == "UTC":
                stamp = datetime.datetime.strptime(line[:23], "%Y-%m-%d %H:%M:%S.%f")
                return stamp.replace(tzinfo=datetime.timezone.utc).timestamp()
        return None

    def probes(self):
        """Linhas da sonda, emitidas dentro da sessão do pool: (pid, application_name, valor_ms, origem)."""
        found = (re.search(r"sonda-idle pid=(\d+) app=(\S*) valor_ms=(\d+) origem=(.+)$", line)
                 for line in self.server_log())
        return [match.groups() for match in found if match]

    def effective(self, role, db):
        """valor|origem do prazo de ociosidade num login novo por psql (não atesta o pool)."""
        return self.docker("exec", self.pg, "psql", "-X", "-q", "-At", "-h", "127.0.0.1", "-U", role, "-d", db, "-c",
                           "SELECT setting || '|' || source FROM pg_settings "
                           "WHERE name = 'idle_in_transaction_session_timeout'").stdout.strip()

    def lock_timeouts(self, app):
        """Cancelamentos por lock_timeout no log do PostgreSQL (%a no prefixo): separa de banco fora."""
        result = self.docker("logs", self.pg)
        return sum(f"] {app} ERROR:  canceling statement due to lock timeout" in line
                   for line in (result.stdout + result.stderr).splitlines())

    def wait_sql(self, query, want, db, deadline=1.5):
        end = time.monotonic() + deadline
        while True:
            got = self.sql(query, db)
            if got == want or time.monotonic() > end:
                return got == want

    # -- CLI da imagem ---------------------------------------------------------------------------

    def _database_env(self, prefix, role, db, app="", options=""):
        query = f"?ApplicationName={app}" if app else ""
        if options:  # só para o controle de detecção da sonda
            query += "&options=" + urllib.parse.quote(options, safe="")
        return {f"{prefix}_URL": f"jdbc:postgresql://{self.pg_name}:5432/{db}{query}",
                f"{prefix}_USER": role, f"{prefix}_PASSWORD": self.passwords[role]}

    def cli_args(self, role, db, args, extra=()):
        prefix = "IDP_MIGRATION_DATABASE" if role == "idp_migrator" else "IDP_ADMIN_DATABASE"
        env = self._database_env(prefix, role, db)
        flags = [x for name in env for x in ("-e", name)]
        if not self.net_id:
            raise Abort("recusado: rede não conferida", "identidade")
        return (["docker", "run", "--rm", "--pull=never", "--label", f"{LABEL}={self.run_id}", "--network", self.net_id,
                 *WEB_LIMITS, *flags, *extra, self.image, *args], env)

    def cli(self, role, db, *args):
        command, env = self.cli_args(role, db, args)
        result = self.auxiliary(command, env)
        if result.returncode:
            name = " ".join(args[:2])
            name = name if name in CLI_COMMANDS else "outro"
            code = cli_error_code(result.stdout + result.stderr)
            raise Abort(f"CLI {name} saiu {result.returncode}: {code}", "cli", code, name, result.returncode)
        return result.stdout

    # -- web -------------------------------------------------------------------------------------

    def start_web(self, slot, db, options=""):
        self.sequence += 1
        name = f"idp-rep-{slot}-{self.sequence}-{self.run_id}"
        env = self._database_env("IDP_RUNTIME_DATABASE", "idp_runtime", db, app=f"idp-{slot}", options=options)
        flags = [x for key in env for x in ("-e", key)]
        if not self.net_id:
            raise Abort("recusado: rede não conferida", "identidade")
        cid = self.run_detached("--name", name, "--label", f"{LABEL}={self.run_id}", "--network", self.net_id,
                                *WEB_LIMITS, "-p", "127.0.0.1::8080", *flags, "-e", f"IDP_PUBLIC_ORIGIN={ORIGIN}",
                                "-e", "IDP_HTTP_HOST=0.0.0.0", self.image, "serve", env=env)
        web = Web(slot, f"{slot}-{self.sequence}", cid, db)
        self.webs.append(web)
        self.wait_web(web)
        return web

    def wait_web(self, web, deadline=90):
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            self.refresh(web)
            if self.raw(web, "GET", "/api/health/live", timeout=1).status == 200:
                return
            time.sleep(0.2)
        code = self.inspect(web.cid, "{{.State.ExitCode}}")  # sem repassar o log de partida
        raise Abort(f"{web.name} não subiu (saída do contêiner {code})")

    def refresh(self, web):
        """Relê identidade e porta, que mudam a cada partida. Sem destino certo `port` fica vazio e nada é enviado."""
        web.port = None
        cid = self.owned(web.cid)
        state = self.effective_state(cid)
        web.started_at, web.pid = state["started"], state["pid"]
        if state["running"] is not True or not web.pid:
            return
        self.verify_effective(web.name, state, self.image)
        web.ip = state["networks"][0].get("IPAddress")
        published = self.docker("port", cid, "8080/tcp", ok=False)
        lines = published.stdout.strip().splitlines()
        if published.returncode or not lines:
            return  # ainda não publicada
        found = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", lines[0])
        port = int(found[1]) if found and len(lines) == 1 else 0
        if not 0 < port <= 65535 or state["ports"].get("8080/tcp") != [{"HostIp": "127.0.0.1", "HostPort": str(port)}]:
            raise Abort(f"recusado: publicação de {web.name} não confere", "identidade")
        again = self.effective_state(cid)
        if (again["running"], again["started"], again["pid"]) != (True, web.started_at, web.pid):
            return  # a instância mudou durante a leitura
        if any(other.port == port for other in self.live_webs() if other is not web):
            raise Abort("recusado: porta publicada repetida entre réplicas vivas", "identidade")
        web.port = port

    def logs(self, web):
        if web.final_log is not None:
            return web.final_log
        result = self.docker("logs", web.cid)
        return result.stdout + result.stderr

    def remove(self, web):
        """Guarda o log sanitizado e remove o contêiner."""
        if web.final_log is not None:
            return
        self.owned(web.cid)
        if self.inspect(web.cid, "{{.State.Paused}}") == "true":
            self.control(web, "unpause")
        text = self.logs(web)
        if not text:
            raise Abort("log da réplica vazio: evidência perdida", "docker")
        leaked = self.report.secrets_in(text)
        if leaked:
            self.report.check("SEG", f"{web.name}: log sem segredos sintéticos", False, f"{leaked} presentes")
        if self.keep_logs:
            self.save(os.path.join("replicas", f"{web.name}.log"), text)
        web.final_log = text
        self.destroy(web.cid)

    def records(self, web, correlation):
        """Linhas do log que citam a correlação, no texto ou no campo; None se não for objeto JSON sem repetição."""
        found = []
        for line in self.logs(web).splitlines():
            record = parsed(line)
            if correlation in line or (record and record.get("correlation") == correlation):
                found.append(record)
        return found

    def requests(self, response, correlation):
        """Os `http_request` do produto com a correlação exata no log da réplica que atendeu."""
        return [r for r in self.records(response.web, correlation)
                if r and (r.get("source"), r.get("event"), r.get("correlation")) == (SOURCE, "http_request", correlation)]

    def elsewhere(self, web, correlation):
        return [other.name for other in self.webs if other is not web and correlation in self.logs(other)]

    def unavailable_response(self, response):
        """503 genérico e `no-store` por banco indisponível. Uma só correlação UUID; no log de quem atendeu, só um
        `database_failure`/`database-unavailable` e um `http_request` 503; nada na outra réplica."""
        correlation = single_correlation(response)
        names = [name.lower() for name, _ in response.pairs]
        if (not correlation or response.status != 503 or response.set_cookies or len(names) != len(set(names))
                or response.body != UNAVAILABLE
                or any(response.headers.get(name) != value for name, value in UNAVAILABLE_HEADERS.items())
                or any(name not in UNAVAILABLE_HEADERS and not (name in TRANSPORT and TRANSPORT[name].fullmatch(value))
                       for name, value in response.headers.items())
                or response.headers.get("content-length") not in (None, str(len(response.body.encode())))):
            return False
        end = time.monotonic() + 5  # o log do contêiner pode atrasar
        while len(records := self.records(response.web, correlation)) < 2 and time.monotonic() < end:
            time.sleep(0.1)
        common = {"level": "error", "source": SOURCE, "correlation": correlation}
        failure = {**common, "event": "database_failure", "reason": "database-unavailable"}
        request = {**common, "event": "http_request", "status": 503, "origin_match": True, "csrf_match": True}
        seen = "\n".join([*(f"{n}: {v}" for n, v in response.pairs), response.body, *map(json.dumps, records)])
        return (len(records) == 2
                and any(exact_record(a, failure) and exact_record(b, request) for a, b in (records, records[::-1]))
                and not self.elsewhere(response.web, correlation)
                and not any(text in seen for text in HIDDEN) and not self.report.secrets_in(seen))

    def live_webs(self):
        return [w for w in self.webs if w.final_log is None]

    def save(self, relative, text):
        """Arquivo novo e privado; nunca sobrescreve evidência."""
        fd = os.open(os.path.join(self.out, relative), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as target:
            target.write(self.report.scrub(text))

    def save_summary(self, scenario):
        """`resumo.json`: o derivado que pode sair da pasta da rodada, sem texto livre. Criado uma só vez."""
        with open(os.path.join(self.out, "regressao-clojure.sha256"), "rb") as source:
            manifest = hashlib.sha256(source.read()).hexdigest()
        self.save("resumo.json", json.dumps({
            "cenario": scenario, "rodada": self.run_id, "imagem": self.image, "postgres": self.pg_image,
            "manifesto": manifest, "identidade_com_a_base": bool(os.environ.get("REPLICAS_BASE_IMAGE")),
            **self.report.summary()}, sort_keys=True) + "\n")

    # -- HTTP ------------------------------------------------------------------------------------

    def raw(self, web, method, path, headers=None, body=None, timeout=15):
        """Uma conexão nova por requisição: nada fica preso à réplica anterior. Sem destino certo, nada é enviado."""
        if not web.port:
            return Response(web, method, path, 0, {}, [], "", 0)
        started = time.monotonic()
        connection = http.client.HTTPConnection("127.0.0.1", web.port, timeout=timeout)
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", ORIGIN_HOST)
            connection.putheader("Connection", "close")
            for name, value in (headers or {}).items():
                connection.putheader(name, value)
            data = body.encode() if body is not None else None
            if data is not None:
                connection.putheader("Content-Length", str(len(data)))
            connection.endheaders(data)
            response = connection.getresponse()
            pairs = response.getheaders()
            text = response.read().decode("utf-8", "replace")
            status = response.status
        except (OSError, http.client.HTTPException):
            pairs, text, status = [], "", 0  # sem resposta: nunca conta como recusa nem como êxito
        finally:
            connection.close()
        lowered = {k.lower(): v for k, v in pairs}
        cookies = [v for k, v in pairs if k.lower() == "set-cookie"]
        return Response(web, method, path, status, lowered, cookies, text,
                        int((time.monotonic() - started) * 1000), pairs)

    def request(self, web, browser, method, path, form=None, headers=None, origin=ORIGIN, timeout=15,
                attribute=True):
        sent = {}
        cookie = browser.header(path)
        if cookie:
            sent["Cookie"] = cookie
        if method == "POST" and origin is not None:
            sent["Origin"] = origin
        body = None
        if form is not None:
            sent["Content-Type"] = "application/x-www-form-urlencoded"
            body = urllib.parse.urlencode(form)
        sent.update(headers or {})
        response = self.raw(web, method, path, sent, body, timeout)
        browser.absorb(response.set_cookies)
        if attribute:
            self.attribute(response)
        return response

    def attribute(self, response):
        """I1: um só cabeçalho UUID, um `http_request` com o status da resposta no log da réplica esperada, e a
        correlação em nenhum outro."""
        if not response.status:
            return
        correlation, web = single_correlation(response), response.web
        requests, end = [], time.monotonic() + 5
        while correlation and not (requests := self.requests(response, correlation)) and time.monotonic() < end:
            time.sleep(0.1)
        here = len(requests) == 1 and type(requests[0].get("status")) is int and requests[0]["status"] == response.status
        elsewhere = self.elsewhere(web, correlation) if correlation else []
        fresh = correlation not in self.seen
        self.seen.add(correlation)
        if here and fresh and not elsewhere:
            self.correlated += 1
        else:
            self.misattributed += 1
            self.report.check("I1", f"correlação atribuída só a {web.name}", False,
                              f"no esperado={here} em outros={elsewhere} inédita={fresh}")

    def log_events(self, response):
        """Linhas JSON do log da réplica com a correlação exata no campo: [(evento, motivo)], só categorias."""
        found = []
        for line in self.logs(response.web).splitlines():
            record = parsed(line)
            if response.correlation and record and record.get("correlation") == response.correlation:
                found.append((category(record.get("event"), EVENTS), category(record.get("reason"), REASONS)))
        return found

    def held_request(self, web, path):
        """Abre um POST admitido pelo servidor e retém o corpo, para haver requisição em curso."""
        if not web.port:
            raise Abort("requisição retida sem destino certo")
        connection = socket.create_connection(("127.0.0.1", web.port), timeout=20)
        connection.sendall((f"POST {path} HTTP/1.1\r\nHost: {ORIGIN_HOST}\r\nOrigin: {ORIGIN}\r\n"
                            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 64\r\n"
                            "Expect: 100-continue\r\nConnection: close\r\n\r\n").encode())
        if b" 100 " not in connection.recv(4096).split(b"\r\n")[0]:
            raise Abort("requisição retida não foi admitida")
        return connection

    # -- encerramento ----------------------------------------------------------------------------

    def secrets_clean(self):
        """Antes de sanitizar: nenhum valor sensível nos logs de web e do banco."""
        webs = sum(self.report.secrets_in(self.logs(w)) for w in self.webs)
        result = self.docker("logs", self.pg)
        return webs, self.report.secrets_in(result.stdout + result.stderr)

    def mine(self, kind):
        """Recursos desta rodada, pelo rótulo; None se a consulta falhar. Nada de outros projetos é listado."""
        command = {"contêineres": ("ps", "-aq", "--no-trunc"), "redes": ("network", "ls", "-q", "--no-trunc"),
                   "volumes": ("volume", "ls", "-q")}[kind]
        try:
            result = self.docker(*command, "--filter", f"label={LABEL}={self.run_id}", ok=False)
        except (OSError, subprocess.SubprocessError, Abort):
            return None
        return result.stdout.split() if result.returncode == 0 else None

    def absent(self, kind, ref):
        """Ausência positiva por identidade: a consulta respondeu e não devolveu nada."""
        command, field = {"contêineres": (("ps", "-aq", "--no-trunc"), "id"),
                          "redes": (("network", "ls", "-q", "--no-trunc"), "id"),
                          "volumes": (("volume", "ls", "-q"), "name")}[kind]
        try:
            result = self.docker(*command, "--filter", f"{field}={ref}", ok=False)
        except (OSError, subprocess.SubprocessError, Abort):
            return False
        return result.returncode == 0 and not result.stdout.strip()

    def close(self, deadline=CLOSE_S):
        """Limpeza, inclusive após erro, com prazo próprio. Só o que tem ID devolvido na criação, com identidade
        reconfirmada; réplica ou banco sem a evidência lida fica preservado. A consulta pelo rótulo detecta resíduo e
        cada identidade registrada precisa responder ausente."""
        self.closing_until = time.monotonic() + deadline
        for web in self.live_webs():
            try:
                self.remove(web)
            except Exception as error:  # a limpeza segue
                self.report.info("FIM", f"{web.name} não encerrada: {type(error).__name__}")
        kept = {w.cid: w.name for w in self.webs if w.final_log is None}  # log não lido
        if self.pg:
            try:
                self._check_postgres_log()
            except Exception as error:
                self.report.info("FIM", f"evidência não lida: {type(error).__name__}")
                kept[self.pg] = "PostgreSQL"
        for cid in list(self.containers):
            if cid in kept:
                continue
            try:
                self.destroy(cid)
            except Exception as error:
                self.report.info("FIM", f"contêiner não removido: {type(error).__name__}")
        for kind, noun, created in (("redes", "network", self.net_id), ("volumes", "volume", self.volume)):
            for ref in self.mine(kind) or []:
                try:  # só o que esta rodada criou e conferiu; o resto fica intocado e reprova a limpeza
                    if ref != created or self.identity(noun, ref) != self.expected_identity(noun, ref):
                        raise Abort("recusado: identidade não confere")
                    self.docker(noun, "rm", ref, ok=False)
                except Exception as error:
                    self.report.info("FIM", f"{noun} não removido: {type(error).__name__}")
        left = {kind: self.mine(kind) for kind in ("contêineres", "redes", "volumes")}
        failed = [kind for kind, found in left.items() if found is None]
        self.report.check("FIM", "sem resíduo desta rodada (contêineres, redes, volumes)",
                          not failed and not any(left.values()),
                          f"consulta de limpeza falhou: {', '.join(failed)}" if failed
                          else {kind: len(found) for kind, found in left.items()})
        present = sorted(kind for kind, ref in self.registered if not self.absent(kind, ref))
        self.report.check("FIM", "ausência positiva de cada identidade registrada", not present, present or "")
        self.report.check("FIM", "evidência obrigatória lida (logs das réplicas e do PostgreSQL)", not kept,
                          sorted(kept.values()) or "")
        self.report.check("FIM", "fechamento dentro do prazo", time.monotonic() <= self.closing_until)

    def _check_postgres_log(self):
        result = self.docker("logs", self.pg)
        text = result.stdout + result.stderr
        if not text:
            raise Abort("log do PostgreSQL vazio: evidência perdida", "docker")
        if self.report.secrets_in(text):
            self.report.check("SEG", "PostgreSQL: log sem segredos sintéticos", False)
        if self.keep_logs:
            self.save("postgres.log", text)


class Background:
    """Requisição em outra thread; a atribuição (I1) é feita no `join`."""

    def __init__(self, lab, function):
        self.lab, self.result, self.error = lab, None, None

        def target():
            try:
                self.result = function()
            except Exception as error:  # reapresentado em join
                self.error = error

        self.thread = threading.Thread(target=target, daemon=True)
        self.thread.start()

    def join(self, timeout=100):
        self.thread.join(timeout)
        if self.thread.is_alive():
            raise Abort("requisição em segundo plano não terminou")
        if self.error:
            raise self.error
        if self.result is not None:
            self.lab.attribute(self.result)
        return self.result


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()
