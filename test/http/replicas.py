"""Jornada HTTP entre duas réplicas da mesma imagem (item 58, critério 4). Chamado por scripts/replicas-check.sh.

Uso: python3 -I test/http/replicas.py <id-da-imagem> <imagem-postgres> <raiz-do-projeto> <saída> <rodada>

PASS/FAIL são requisitos funcionais. OBS caracteriza comportamento em falha, sem veredito. INVALID é condição
de ensaio não obtida (barreira, 503 na disputa) e reprova a rodada. Nenhum POST é repetido.
"""
import collections
import os
import secrets
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I não inclui o diretório do script
from idle_timeout import IdleTimeoutTrial  # noqa: E402
from lab import (CORRELATION, LABEL, ORIGIN, Abort, Background, Browser, Lab, Report, Tx, token_hash,  # noqa: E402
                 describe, parsed, quiet_tracebacks, single_correlation)

MAIN = "idp_rep"
JOURNEY_S = 900  # prazo da jornada; o fechamento tem o próprio (lab.CLOSE_S)
Account = collections.namedtuple("Account", "realm uid email password")


class Journey:
    def __init__(self, lab):
        self.lab, self.report = lab, lab.report
        self.r1 = self.r2 = None
        self.db = MAIN
        self.realm_names, self.base = {}, {}

    # ---------------------------------------------------------------- preparo

    def read(self, relative):
        with open(os.path.join(self.lab.root, relative), encoding="utf-8") as source:
            return source.read()

    def bootstrap(self, db):
        self.lab.sql(self.read("test/fixtures/api-bootstrap.sql"), db)

    def setup(self):
        lab, pw = self.lab, self.lab.passwords
        lab.start_postgres(MAIN)
        self.report.info("AMB", "PostgreSQL " + lab.sql("SHOW server_version;", MAIN))
        lab.sql(f"CREATE ROLE idp_migrator LOGIN PASSWORD '{pw['idp_migrator']}';"
                f"CREATE ROLE idp_admin LOGIN PASSWORD '{pw['idp_admin']}';"
                "CREATE ROLE idp_operator NOLOGIN; GRANT idp_operator TO idp_admin;"
                f"CREATE ROLE idp_runtime LOGIN PASSWORD '{pw['idp_runtime']}';"
                "REVOKE ALL ON SCHEMA public FROM PUBLIC;"
                "GRANT USAGE, CREATE ON SCHEMA public TO idp_migrator;"
                "GRANT USAGE ON SCHEMA public TO idp_admin, idp_runtime;", MAIN)
        self.bootstrap(MAIN)
        lab.cli("idp_migrator", MAIN, "migrate")
        lab.sql(self.read("test/fixtures/grants.sql").replace("poc_idp_local_test", MAIN), MAIN)
        for label in ("A", "B"):
            realm = lab.sql("INSERT INTO realms (id, display_name) VALUES (gen_random_uuid(), "
                            f"'Realm Ficticio {label}') RETURNING id;", MAIN)
            setattr(self, label, realm)
            self.realm_names[realm] = f"Realm Ficticio {label}"
        # um hash real por realm, pela CLI em TTY; as demais contas sintéticas copiam o hash por SQL
        self.provision(self.A, "base@example.test")
        self.provision(self.B, "ana@example.test")

    def provision(self, realm, email):
        password = self.report.secret("Ficticia-" + secrets.token_hex(9))
        command, env = self.lab.cli_args("idp_admin", MAIN, ["user", "provision", realm, email], extra=("-it",))
        result = self.lab.auxiliary(command, env, stdin=f"{password}\n{password}\n", timeout=60,
                                    wrapper=("python3", "-I", os.path.join(self.lab.root, "test/e2e/pty_cli.py")))
        if result.returncode or "__PTY_ECHO_LEAK__" in result.stdout:
            raise Abort(f"provisionamento por TTY falhou: saída {result.returncode}", "cli", status=result.returncode)
        self.base[realm] = (email, password)

    def account(self, realm, tag):
        source, password = self.base[realm]
        email = f"{tag}@example.test"
        uid = self.lab.sql("INSERT INTO realm_users (id, realm_id, email, password_hash) "
                           f"SELECT gen_random_uuid(), realm_id, '{email}', password_hash FROM realm_users "
                           f"WHERE realm_id = '{realm}' AND email = '{source}' RETURNING id;", self.db)
        return Account(realm, uid, email, password)

    def grant_admin(self, account):
        self.lab.cli("idp_admin", self.db, "user", "grant-admin", account.realm, account.uid)

    def clone(self, name):
        """Cópia consistente do banco, para o controle negativo. Exige nenhum web conectado."""
        self.lab.sql(f"CREATE DATABASE {name} TEMPLATE {MAIN};", "postgres")
        self.bootstrap(name)  # ajustes de log por banco não vêm no TEMPLATE

    def start_pair(self, second_db=None):
        self.r1 = self.lab.start_web("r1", self.db)
        self.r2 = self.lab.start_web("r2", second_db or self.db)
        for web in (self.r1, self.r2):
            self.wait_ready(web, "PREP")

    def stop_pair(self):
        for web in (self.r1, self.r2):
            self.lab.remove(web)

    def wait_ready(self, web, tag, deadline=45):
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            self.lab.refresh(web)
            if self.lab.raw(web, "GET", "/api/health/ready", timeout=8).status == 200:
                return
            time.sleep(0.3)
        raise Abort(f"{tag}: {web.name} sem ready 200 em {deadline}s")

    # ---------------------------------------------------------------- HTTP

    def browser(self):
        return Browser(self.report)

    def form(self, web, browser, realm):
        return self.lab.request(web, browser, "GET", f"/realms/{realm}/login")

    def post_login(self, web, browser, account, password=None, csrf=None, origin=ORIGIN, **options):
        fields = {"csrf": browser.value(f"idp_csrf_{account.realm}") if csrf is None else csrf,
                  "email": account.email, "password": account.password if password is None else password}
        return self.lab.request(web, browser, "POST", f"/realms/{account.realm}/login", form=fields,
                                origin=origin, **options)

    def login(self, form_web, post_web, account, password=None):
        browser = self.browser()
        form = self.form(form_web, browser, account.realm)
        return browser, form, self.post_login(post_web, browser, account, password)

    def signed_in(self, form_web, post_web, account):
        browser, _, response = self.login(form_web, post_web, account)
        if response.status != 303 or not browser.value(f"idp_session_{account.realm}"):
            raise Abort(f"preparo: login em {post_web.name} respondeu {response.status}")
        return browser

    def page(self, web, browser, realm, **options):
        return self.lab.request(web, browser, "GET", f"/realms/{realm}/session", **options)

    def is_session(self, response, account):
        return response.status == 200 and response.identity == (self.realm_names[account.realm], account.email)

    @staticmethod
    def is_refused(response):
        return response.status == 303 and response.location.endswith("/login")

    def with_token(self, web, realm, token):
        """Reapresenta um token como cookie de sessão do realm informado."""
        return self.page(web, self.browser(), realm, headers={"Cookie": f"idp_session_{realm}={token}"})

    def logout(self, web, browser, realm):
        return self.lab.request(web, browser, "POST", f"/realms/{realm}/logout",
                                form={"csrf": browser.value(f"idp_csrf_{realm}")})

    def admin(self, web, browser, realm, suffix="", method="GET"):
        headers = {"x-csrf-token": browser.value(f"idp_csrf_{realm}")} if method == "POST" else {}
        return self.lab.request(web, browser, method, f"/realms/{realm}/admin/users{suffix}", headers=headers)

    # ---------------------------------------------------------------- SQL observado

    def counter(self, account, db=None):
        return int(self.lab.sql("SELECT coalesce((SELECT attempts FROM login_attempts WHERE "
                                f"realm_id = '{account.realm}' AND email = '{account.email}'), 0);", db or self.db))

    def sessions(self, account, db=None):
        return int(self.lab.sql(f"SELECT count(*) FROM realm_sessions WHERE user_id = '{account.uid}';", db or self.db))

    def both(self):
        return (self.r1, self.r2)

    # ---------------------------------------------------------------- sondas comuns a controle e jornada

    def probe_continuity(self, first, second, account):
        """Formulário em `first`, login em `second`, sessão em `first`."""
        browser, form, login = self.login(first, second, account)
        return browser, form, login, self.page(first, browser, account.realm)

    def probe_attempts(self, account):
        """Quatro erradas alternadas; quinta correta em r1 e sexta, também correta, em r2."""
        wrong = [self.login(web, web, account, "senha-errada")[2] for web in (self.r1, self.r2) * 2]
        return wrong + [self.login(web, web, account)[2] for web in (self.r1, self.r2)]

    # ---------------------------------------------------------------- I2

    def negative_control(self):
        check, tag = self.report.check, "I2"
        continuity, limit = self.account(self.A, "ctl-continuidade"), self.account(self.A, "ctl-limite")
        self.clone("idp_ctl1")
        self.start_pair("idp_ctl1")
        self.report.info(tag, "controle negativo: r1 no banco principal, r2 em cópia anterior às sessões")
        for first, second in (self.both(), self.both()[::-1]):
            _, form, login, session = self.probe_continuity(first, second, continuity)
            check(tag, f"falsa continuidade detectada (login em {second.slot}, sessão em {first.slot})",
                  form.status == 200 and login.status == 303 and self.is_refused(session),
                  f"formulário {form.status}, login {login.status}, sessão {session.status}")
        statuses = [r.status for r in self.probe_attempts(limit)]
        counters = (self.counter(limit), self.counter(limit, "idp_ctl1"))
        check(tag, "tentativas não compartilhadas detectadas (sexta aceita, contadores separados)",
              statuses == [401] * 4 + [303, 303] and counters == (3, 3), f"{statuses} contadores={counters}")
        self.stop_pair()
        self.negative_revocation()

    def negative_revocation(self):
        check, tag, realm = self.report.check, "I2", self.A
        out, suspended, boss = (self.account(realm, n) for n in ("ctl-saida", "ctl-suspensa", "ctl-admin"))
        self.grant_admin(boss)
        self.start_pair()
        sessions = [(a, self.signed_in(self.r1, self.r1, a)) for a in (out, suspended, boss)]
        (_, b_out), (_, b_susp), (_, b_boss) = sessions

        def accepted():
            pages = all(self.is_session(self.page(w, b, a.realm), a) for a, b in sessions for w in self.both())
            return pages and all(self.admin(w, b_boss, realm).status == 200 for w in self.both())

        check(tag, "controle positivo: três sessões aceitas nas duas, banco comum", accepted())
        self.stop_pair()
        self.clone("idp_ctl2")
        self.start_pair("idp_ctl2")
        check(tag, "controle positivo repetido: após copiar o banco, aceitas nas duas", accepted())

        old = b_out.copy()
        logout = self.logout(self.r1, b_out, realm)
        here, there = self.page(self.r1, old.copy(), realm), self.page(self.r2, old.copy(), realm)
        check(tag, "falsa revogação detectada: logout em r1, token ainda aceito em r2",
              logout.status == 303 and self.is_refused(here) and self.is_session(there, out),
              f"logout {logout.status}, r1 {here.status}, r2 {there.status}")
        action = self.admin(self.r1, b_boss, realm, f"/{suspended.uid}/suspend", "POST")
        here, there = self.page(self.r1, b_susp.copy(), realm), self.page(self.r2, b_susp.copy(), realm)
        check(tag, "falsa revogação detectada: suspensão em r1, sessão ainda aceita em r2",
              action.status == 200 and self.is_refused(here) and self.is_session(there, suspended),
              f"suspensão {action.status}, r1 {here.status}, r2 {there.status}")
        self.lab.cli("idp_admin", self.db, "user", "revoke-admin", realm, boss.uid)
        here, there = self.admin(self.r1, b_boss, realm), self.admin(self.r2, b_boss, realm)
        check(tag, "falsa revogação detectada: mandato retirado, ainda aceito em r2",
              here.status == 401 and there.status == 200, f"r1 {here.status}, r2 {there.status}")
        self.stop_pair()

    # ---------------------------------------------------------------- I1

    def identify(self, web):
        self.report.info("I1", f"{web.name} id={web.cid} StartedAt={web.started_at} Pid={web.pid} "
                               f"ip={web.ip} porta={web.port} ApplicationName={web.app}")

    def pools(self, web):
        total, matched = self.lab.sql(
            "SELECT count(*) || ' ' || count(*) FILTER (WHERE host(client_addr) = "
            f"'{web.ip}' AND backend_start > '{web.started_at}') FROM pg_stat_activity "
            f"WHERE datname = '{self.db}' AND usename = 'idp_runtime' AND application_name = '{web.app}';", self.db).split()
        self.report.check("I1", f"pool de {web.name}: conexões com o IP e posteriores à partida da réplica",
                          0 < int(total) <= 4 and total == matched, f"{matched}/{total} ip={web.ip}")

    # ---------------------------------------------------------------- T1

    def t1(self):
        check, tag, realm = self.report.check, "T1", self.A
        account = self.account(realm, "ana")  # homônima da conta de B
        cookies = collections.defaultdict(set)
        for first, second in (self.both(), self.both()[::-1]):
            browser, form, login, session = self.probe_continuity(first, second, account)
            check(tag, f"formulário em {first.slot}, login em {second.slot}, sessão em {first.slot} com identidade",
                  form.status == 200 and login.status == 303 and self.is_session(session, account),
                  f"{form.status}/{login.status}/{session.status} {session.identity[1]}")
            check(tag, f"mesma sessão aceita também em {second.slot}",
                  self.is_session(self.page(second, browser, realm), account))
            for kind, response in (("csrf", form), ("sessao", login)):
                raw = response.set_cookies[0]
                cookies[kind].add(tuple(p.strip() for p in raw.split(";")[1:]))
        check(tag, "atributos de cookie iguais nas duas e restritos ao realm",
              cookies["csrf"] == {(f"Path=/realms/{realm}/", "SameSite=Lax")}
              and cookies["sessao"] == {(f"Path=/realms/{realm}/", "HttpOnly", "SameSite=Lax")},
              {k: list(v) for k, v in cookies.items()})

        target = self.account(realm, "t1-negativa")
        browser, other = self.browser(), self.browser()
        self.form(self.r1, browser, realm)
        self.form(self.r1, other, realm)
        bad = self.post_login(self.r2, browser.copy(), target, csrf=other.value(f"idp_csrf_{realm}"))
        check(tag, "CSRF de outro navegador recusado na outra réplica", bad.status == 403, bad.status)
        bad = self.post_login(self.r2, browser.copy(), target, origin="http://intruso.test")
        check(tag, "Origin errada recusada", bad.status == 403, bad.status)
        check(tag, "recusas sem tentativa e sem sessão",
              (self.counter(target), self.sessions(target)) == (0, 0), (self.counter(target), self.sessions(target)))

        homonym = Account(self.B, self.lab.sql(
            f"SELECT id FROM realm_users WHERE realm_id = '{self.B}' AND email = 'ana@example.test';", self.db),
            "ana@example.test", self.base[self.B][1])
        token = self.signed_in(self.r1, self.r2, account).value(f"idp_session_{realm}")
        for web in self.both():
            check(tag, f"controle: token de A aceito em A em {web.slot}",
                  self.is_session(self.with_token(web, realm, token), account))
            response = self.with_token(web, self.B, token)
            check(tag, f"token de A recusado em B em {web.slot}", self.is_refused(response), response.status)
        wrong = self.login(self.r1, self.r2, homonym, password=account.password)[2]
        check(tag, "senha da conta de A recusada na homônima de B", wrong.status == 401, wrong.status)
        check(tag, "controle: homônima de B entra com a própria senha",
              self.login(self.r2, self.r1, homonym)[2].status == 303)
        browser = self.browser()
        self.form(self.r1, browser, realm)
        crossed = self.post_login(self.r2, browser, homonym, csrf=browser.value(f"idp_csrf_{realm}"))
        check(tag, "formulário de A não vale em B", crossed.status == 403, crossed.status)

    # ---------------------------------------------------------------- T2

    def delegated(self, response, action, account, actor, dropped):
        """A resposta e o evento persistido são o mesmo ato: ID, correlação, ação, autor, alvo e efeito na conta.
        `dropped` é a queda de sessões do alvo medida no banco: a resposta e o evento têm de declarar essa."""
        body = parsed(response.body) or {}
        event, correlation = body.get("event_id"), single_correlation(response)
        revoked = body.get("sessions_revoked")
        if not (response.status == 200 and body.get("changed") is True and body.get("outcome") == "state_changed"
                and correlation and body.get("correlation") == correlation
                and isinstance(event, str) and CORRELATION.fullmatch(event)
                and type(revoked) is int and revoked == dropped):
            return False
        row = self.lab.sql(
            "SELECT concat_ws('|', e.action, e.changed::int, e.outcome, e.realm_id, e.user_id, e.actor_user_id, "
            "e.correlation, e.sessions_revoked, u.active::int, "
            "(SELECT count(*) FROM user_admin_events o WHERE o.correlation = e.correlation), "
            "(SELECT count(*) FROM realm_sessions s WHERE s.user_id = e.user_id)) "
            f"FROM user_admin_events e JOIN realm_users u ON u.id = e.user_id WHERE e.id = '{event}';", self.db)
        return row == "|".join(map(str, (action, 1, "state_changed", account.realm, account.uid, actor.uid,
                                         correlation, revoked, int(action == "reactivate"), 1, 0)))

    def t2(self):
        check, tag, realm = self.report.check, "T2", self.A
        account = self.account(realm, "t2-conta")
        neighbor = self.account(realm, "t2-vizinha")
        homonym = self.account(self.B, "t2-conta")
        boss = self.account(realm, "t2-admin")
        self.grant_admin(boss)
        first = self.signed_in(self.r1, self.r1, account)
        second = self.signed_in(self.r2, self.r2, account)
        reserved = self.signed_in(self.r2, self.r1, account)  # fica sem uso entre a suspensão e a reativação
        others = [(neighbor, self.signed_in(self.r1, self.r2, neighbor)),
                  (homonym, self.signed_in(self.r2, self.r1, homonym))]
        boss_browser = self.signed_in(self.r1, self.r1, boss)

        def accepted(browser, who=account):
            return all(self.is_session(self.page(w, browser.copy(), who.realm), who) for w in self.both())

        def refused(browser):
            """O cookie original, intacto, apresentado a cada destino: uma recusa não limpa a seguinte."""
            return all(self.is_refused(self.page(w, browser.copy(), realm)) for w in self.both())

        def neighbors(moment):
            check(tag, f"{moment}: vizinha de A e homônima de B seguem 200 nas duas",
                  all(accepted(browser, who) for who, browser in others))

        check(tag, "controle antes do logout: 200 nas duas", accepted(first))
        old = first.copy()
        response = self.logout(self.r2, first, realm)
        check(tag, "logout em r2 responde 303 e expira o cookie",
              response.status == 303 and not first.value(f"idp_session_{realm}"), response.status)
        check(tag, "token revogado em r2 recusado em r1 e r2", refused(old))
        neighbors("após logout")

        check(tag, "controle antes da suspensão: 200 nas duas", accepted(second))
        check(tag, "controle antes da suspensão: segunda sessão, a reservar, 200 nas duas", accepted(reserved))
        probed, kept = (b.value(f"idp_session_{realm}") for b in (second, reserved))
        check(tag, "sessões sondada e reservada: cookies não vazios e distintos",
              bool(probed) and bool(kept) and probed != kept)
        path = f"/{account.uid}"
        live = self.sessions(account)  # a sondada e a reservada; a primeira saiu no logout
        response = self.admin(self.r1, boss_browser, realm, path + "/suspend", "POST")
        left = self.sessions(account)
        check(tag, "suspensão delegada em r1: evento persistido com o mesmo ID, correlação, ação e efeito",
              (live, left) == (2, 0) and self.delegated(response, "suspend", account, boss, live - left),
              f"{response.status}, sessões do alvo {live}→{left}")
        check(tag, "sessão recusada em r2 e r1 após suspensão", refused(second))
        response = self.login(self.r2, self.r2, account)[2]
        check(tag, "login da suspensa recusado em r2", response.status == 401, response.status)
        neighbors("após suspensão")
        live = self.sessions(account)
        response = self.admin(self.r2, boss_browser, realm, path + "/reactivate", "POST")
        left = self.sessions(account)
        check(tag, "reativação delegada em r2: evento persistido com o mesmo ID, correlação, ação e efeito",
              (live, left) == (0, 0) and self.delegated(response, "reactivate", account, boss, live - left),
              f"{response.status}, sessões do alvo {live}→{left}")
        check(tag, "token anterior segue recusado nas duas após reativar", refused(second))
        check(tag, "sessão reservada, sem uso durante a suspensão, recusada nas duas após reativar", refused(reserved))
        renewed = self.signed_in(self.r1, self.r1, account)
        check(tag, "novo login válido nas duas", accepted(renewed))
        neighbors("após reativação")

        token = boss_browser.value(f"idp_session_{realm}")
        for web in self.both():
            response = self.lab.request(web, self.browser(), "GET", f"/realms/{self.B}/admin/users",
                                        headers={"Cookie": f"idp_session_{self.B}={token}"})
            check(tag, f"sessão administrativa de A recusada na API de B em {web.slot}",
                  response.status == 401, response.status)
        check(tag, "controle: sessão administrativa 200 nas duas",
              all(self.admin(w, boss_browser, realm).status == 200 for w in self.both()))
        state = (f"SELECT active || ' ' || auth_epoch || ' ' || (SELECT count(*) FROM user_admin_events "
                 f"WHERE user_id = '{neighbor.uid}') FROM realm_users WHERE id = '{neighbor.uid}';")
        before = self.lab.sql(state, self.db)
        self.lab.cli("idp_admin", self.db, "user", "revoke-admin", realm, boss.uid)
        for web in self.both()[::-1]:
            response = self.admin(web, boss_browser, realm)
            check(tag, f"mandato retirado: sessão antiga 401 em {web.slot}", response.status == 401,
                  response.status)
        response = self.admin(self.r2, boss_browser, realm, f"/{neighbor.uid}/suspend", "POST")
        check(tag, "mandato retirado: escrita recusada sem efeito",
              response.status == 401 and self.lab.sql(state, self.db) == before, response.status)
        again = self.signed_in(self.r2, self.r1, boss)
        for web in self.both():
            response = self.admin(web, again, realm)
            check(tag, f"mandato retirado: novo login recebe 403 em {web.slot}", response.status == 403,
                  response.status)
        neighbors("após retirar o mandato")

    # ---------------------------------------------------------------- T3 (e I4)

    def restart(self, web):
        before = (web.cid, web.started_at, web.pid)
        self.lab.control(web, "restart", "-t", "15")
        self.wait_ready(web, "T3")
        self.report.check("T3", f"reinício de {web.slot}: mesmo contêiner, processo novo",
                          web.cid == before[0] and web.started_at != before[1] and web.pid != before[2],
                          f"Pid {before[2]}→{web.pid} StartedAt {web.started_at}")

    def t3(self):
        check, tag, realm = self.report.check, "T3", self.A
        account = self.account(realm, "t3-limite")
        homonym = self.account(self.B, "t3-limite")
        responses = self.probe_attempts(account)
        statuses = [r.status for r in responses]
        check(tag, "quatro erradas 401, quinta correta 303, sexta correta 401",
              statuses == [401] * 4 + [303, 401], statuses)
        events = {tuple(self.lab.log_events(r)) for r in responses if r.status == 401}
        check("I4", "401 do limite e de senha errada: só http_request no log da correlação",
              events == {(("http_request", None),)}, events)
        check(tag, "contador 6 e uma única sessão", (self.counter(account), self.sessions(account)) == (6, 1),
              (self.counter(account), self.sessions(account)))
        check(tag, "homônima de B entra nas duas enquanto A está bloqueada",
              all(self.login(w, w, homonym)[2].status == 303 for w in self.both()))
        for web in self.both():
            self.restart(web)
        statuses = [self.login(w, w, account)[2].status for w in self.both()]
        check(tag, "bloqueio permanece após reiniciar as duas", statuses == [401, 401], statuses)
        check(tag, "contador 8 sem sessão adicional", (self.counter(account), self.sessions(account)) == (8, 1),
              (self.counter(account), self.sessions(account)))
        self.lab.sql("UPDATE login_attempts SET window_started_at = now() - interval '15 minutes 1 second' "
                     f"WHERE realm_id = '{realm}' AND email = '{account.email}';", self.db)
        response = self.login(self.r2, self.r2, account)[2]
        check(tag, "janela vencida (relógio sintético no banco): 303, contador 1",
              response.status == 303 and self.counter(account) == 1, f"{response.status} {self.counter(account)}")
        self.last_slot()

    def last_slot(self):
        check, tag, realm = self.report.check, "T3", self.A
        account = self.account(realm, "t3-vaga")
        statuses = [self.login(w, w, account, "senha-errada")[2].status for w in self.both() * 2]
        if statuses != [401] * 4 or self.counter(account) != 4:
            raise Abort(f"disputa: preparo {statuses}, contador {self.counter(account)}")
        browsers = []
        for web in self.both():
            browsers.append(self.browser())
            self.form(web, browsers[-1], realm)
        barrier = Tx(self.lab, self.db)
        barrier.run("BEGIN; SELECT attempts FROM login_attempts "
                    f"WHERE realm_id = '{realm}' AND email = '{account.email}' FOR UPDATE;")
        started = time.monotonic()
        posts = [Background(self.lab, lambda w=w, b=b: self.post_login(w, b, account, attribute=False))
                 for w, b in zip(self.both(), browsers)]
        waiting = self.lab.wait_sql(
            f"SELECT count(DISTINCT application_name) FROM pg_stat_activity WHERE datname = '{self.db}' "
            "AND application_name IN ('idp-r1', 'idp-r2') AND wait_event_type = 'Lock';", "2", self.db)
        barrier.run("COMMIT;")
        held = time.monotonic() - started
        barrier.close()
        results = [p.join().status for p in posts]
        if not waiting or held >= 2 or 503 in results:
            self.report.invalidate(tag, f"disputa pela última vaga: duas em espera={waiting} "
                                        f"retidas {held:.2f}s respostas={results}")
            return
        self.report.info(tag, f"as duas réplicas esperaram a linha; liberada após {held:.2f}s")
        check(tag, "última vaga: exatamente um 303 e um 401", sorted(results) == [303, 401], results)
        check(tag, "última vaga: uma sessão e contador 6",
              (self.sessions(account), self.counter(account)) == (1, 6),
              (self.sessions(account), self.counter(account)))

    # ---------------------------------------------------------------- T4a

    def t4a(self):
        check, tag, realm = self.report.check, "T4a", self.A
        for web in self.both()[::-1]:
            account = self.account(realm, f"t4a-{web.slot}")
            browser = self.browser()
            self.form(web, browser, realm)
            operator = Tx(self.lab, self.db, user="idp_admin")
            blocker = int(operator.run("SELECT pg_backend_pid();")[-1])
            write = ("SELECT write_status FROM idp_api.account_write("
                     f"'{realm}', '{account.uid}', '{{}}', NULL, gen_random_uuid());")
            status = operator.run("BEGIN; " + write.format("suspend"))
            started = time.monotonic()
            post = Background(self.lab, lambda: self.post_login(web, browser, account, attribute=False))
            waiting = self.lab.wait_sql(
                f"SELECT count(*) FROM pg_stat_activity WHERE datname = '{self.db}' AND application_name = "
                f"'{web.app}' AND wait_event_type = 'Lock' AND wait_event = 'advisory' "
                f"AND pg_blocking_pids(pid) = ARRAY[{blocker}];", "1", self.db)
            status += operator.run(write.format("reactivate") + " COMMIT;")
            held = time.monotonic() - started
            operator.close()
            response = post.join()
            if not waiting or held >= 2 or status != ["ok", "ok"]:
                self.report.invalidate(tag, f"{web.slot}: espera pelo operador={waiting} retida {held:.2f}s "
                                            f"operador={status}")
                continue
            self.report.info(tag, f"login em {web.slot} esperou a trava do realm; suspensão e reativação "
                                  f"confirmadas após {held:.2f}s")
            check(tag, f"login em {web.slot} que atravessa suspensão e reativação: 401 sem cookie de sessão",
                  response.status == 401 and not browser.value(f"idp_session_{realm}"), response.status)
            epoch = self.lab.sql(f"SELECT auth_epoch FROM realm_users WHERE id = '{account.uid}';", self.db)
            check(tag, f"{web.slot}: nenhuma sessão emitida, geração avançada duas vezes",
                  (self.sessions(account), epoch) == (0, "2"), (self.sessions(account), epoch))
            check(tag, f"{web.slot}: controle positivo, novo login 303",
                  self.login(web, web, account)[2].status == 303)

    # ---------------------------------------------------------------- T7

    def reasons(self, response):
        return next((reason for event, reason in self.lab.log_events(response) if event == "database_failure"),
                    "sem database_failure")

    def summary(self, responses):
        groups = collections.defaultdict(list)
        for r in responses:
            groups[(r.status, self.reasons(r) if r.status == 503 else "")].append(r.ms)
        return "; ".join(f"{len(ms)}×{status}{' ' + reason if reason else ''} {min(ms)}-{max(ms)}ms"
                         for (status, reason), ms in sorted(groups.items()))

    def t7(self):
        check, tag, realm = self.report.check, "T7", self.A
        in_a, in_b = self.account(realm, "t7-a"), self.account(self.B, "t7-b")
        a = self.signed_in(self.r1, self.r1, in_a)
        b = self.signed_in(self.r2, self.r2, in_b)
        barrier = Tx(self.lab, self.db)
        barrier.run(f"BEGIN; SELECT pg_advisory_xact_lock(hashtextextended('{realm}', 0));")
        started = time.monotonic()
        burst = [(web, Background(self.lab, lambda w=web: self.page(w, a.copy(), realm, attribute=False, timeout=20)))
                 for web in self.both() for _ in range(12)]
        probes, peak = [], {}
        for offset in (0.4, 2.0, 3.8):
            time.sleep(max(0, started + offset - time.monotonic()))
            for web in self.both():
                probes.append((offset, web, "sessão B", Background(
                    self.lab, lambda w=web: self.page(w, b.copy(), self.B, attribute=False, timeout=20))))
                probes.append((offset, web, "ready", Background(
                    self.lab, lambda w=web: self.lab.request(w, self.browser(), "GET", "/api/health/ready",
                                                             attribute=False, timeout=20))))
            for web in self.both():
                active = int(self.lab.sql("SELECT count(*) FROM pg_stat_activity WHERE application_name = "
                                          f"'{web.app}' AND datname = '{self.db}';", self.db))
                peak[web.slot] = max(peak.get(web.slot, 0), active)
        time.sleep(max(0, started + 5 - time.monotonic()))
        released = time.monotonic()
        barrier.run("COMMIT;")
        barrier.close()
        burst = [(web, job.join()) for web, job in burst]
        probes = [(offset, web, kind, job.join()) for offset, web, kind, job in probes]
        self.report.obs(tag, f"trava do realm A retida por {released - started:.1f}s; "
                             "12 pedidos de sessão de A por réplica")
        for web in self.both():
            self.report.obs(tag, f"{web.slot} sessão A: {self.summary([r for w, r in burst if w is web])}")
        for offset, web, kind, response in probes:
            reason = f" {self.reasons(response)}" if response.status == 503 else ""
            self.report.obs(tag, f"t+{offset}s {web.slot} {kind}: {response.status}{reason} em {response.ms}ms")
        for web in self.both():
            self.report.obs(tag, f"{web.slot}: cancelamentos por lock_timeout no PostgreSQL até aqui = "
                                 f"{self.lab.lock_timeouts(web.app)}")
        check(tag, "nenhum 200 de A concluído antes de liberar a trava",
              all(r.done >= released for _, r in burst if r.status == 200))
        check(tag, "todo 200 traz a identidade do próprio realm",
              all(self.is_session(r, in_a) for _, r in burst if r.status == 200)
              and all(self.is_session(r, in_b) for _, _, k, r in probes if k == "sessão B" and r.status == 200))
        check(tag, "pico de conexões por réplica dentro do pool de 4", all(v <= 4 for v in peak.values()), peak)
        check(tag, "liberada a trava, A e B voltam a 200 nas duas",
              all(self.is_session(self.page(w, a, realm), in_a) and self.is_session(self.page(w, b, self.B), in_b)
                  for w in self.both()))

    # ---------------------------------------------------------------- T5 (I3)

    def hold_realm_lock(self, label):
        """Faz r1 parar dentro da transação que detém a trava do realm: espera a linha da própria sessão."""
        realm = self.A
        victim = self.account(realm, f"{label}-r1")
        witness = self.account(realm, f"{label}-r2")
        other = self.account(self.B, f"{label}-b")
        state = {"victim": victim, "witness": witness, "other": other,
                 "victim_browser": self.signed_in(self.r1, self.r1, victim),
                 "witness_browser": self.signed_in(self.r2, self.r2, witness),
                 "other_browser": self.signed_in(self.r2, self.r2, other)}
        digest = token_hash(state["victim_browser"].value(f"idp_session_{realm}"))
        barrier = Tx(self.lab, self.db)
        blocker = int(barrier.run("SELECT pg_backend_pid();")[-1])
        barrier.run(f"BEGIN; SELECT 1 FROM realm_sessions WHERE token_hash = decode('{digest}', 'hex') FOR UPDATE;")
        state["digest"], state["seen"] = digest, self.last_seen(digest)
        state["barrier"], state["started"] = barrier, time.monotonic()
        state["request"] = Background(self.lab, lambda w=self.r1, b=state["victim_browser"]: self.page(
            w, b, realm, attribute=False, timeout=90))
        found = 0
        while found == 0 and time.monotonic() - state["started"] < 1.2:
            found = self.blocked_backend(self.r1, blocker)
        state["pid"] = found or 0
        state["waiting"] = (self.backend(found) if found else
                            "espera alheia ou ambígua" if found is None else "não observado")
        return state

    def blocked_backend(self, web, blocker):
        """PID do único backend desta réplica preso pela barreira: banco, papel, aplicação, IP e início conferidos.
        0 se ninguém espera; None se há espera alheia ou ambígua."""
        rows = self.lab.sql(
            "SELECT pid || ' ' || (CASE WHEN usename = 'idp_runtime' AND application_name = "
            f"'{web.app}' AND host(client_addr) = '{web.ip}' AND backend_start > '{web.started_at}' "
            f"AND pg_blocking_pids(pid) = ARRAY[{blocker}] THEN 1 ELSE 0 END) FROM pg_stat_activity "
            f"WHERE datname = '{self.db}' AND wait_event_type = 'Lock';", self.db).splitlines()
        if not rows:
            return 0
        pid, _, ours = rows[0].partition(" ")
        return int(pid) if len(rows) == 1 and ours == "1" else None

    def last_seen(self, digest):
        return self.lab.sql("SELECT last_seen_at || ' ' || idle_expires_at FROM realm_sessions "
                            f"WHERE token_hash = decode('{digest}', 'hex');", self.db)

    def release(self, tag, state):
        state["barrier"].run("COMMIT;")
        held = time.monotonic() - state["started"]
        state["barrier"].close()
        fields = state["waiting"].split("|")
        if not state["pid"] or held >= 2 or len(fields) < 3 or fields[2] != "1":
            self.report.invalidate(tag, f"r1 não foi observado em espera com a trava do realm a tempo "
                                        f"(pid={state['pid']}, {state['waiting']}, {held:.2f}s)")
            return False
        self.report.info(tag, f"r1 (pid {state['pid']}) esperando a linha, estado|espera|travas advisory|idade(s) "
                              f"= {state['waiting']}; linha liberada após {held:.2f}s")
        return True

    def backend(self, pid):
        return self.lab.sql(
            "SELECT coalesce((SELECT state || '|' || coalesce(wait_event, '-') || '|' || (SELECT count(*) "
            "FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted) || '|' || "
            "coalesce(round(extract(epoch FROM clock_timestamp() - a.xact_start))::text, '-') "
            f"FROM pg_stat_activity a WHERE a.pid = {pid}), 'ausente');", self.db)

    def recovery(self, tag, state, since):
        """Sonda a sessão de A em r2 (GET, repetível) até 200."""
        attempts = []
        while time.monotonic() - since < 30:
            response = self.page(self.r2, state["witness_browser"], self.A)
            attempts.append(response.status)
            if self.is_session(response, state["witness"]):
                return time.monotonic() - since, attempts
            time.sleep(0.25)
        return None, attempts

    def t5_freeze(self):
        check, tag, realm = self.report.check, "T5", self.A
        effective = self.lab.effective("idp_runtime", self.db)
        check(tag, "controle: prazo de ociosidade efetivo zero no login do runtime", effective == "0|default", effective)
        timeouts = self.lab.lock_timeouts("idp-r2")
        state = self.hold_realm_lock("t5-pausa")
        self.lab.control(self.r1, "pause")
        paused = time.monotonic()
        ok = self.release(tag, state)
        before = self.backend(state["pid"]) if ok else ""
        if ok and not before.startswith("idle in transaction|ClientRead|1|"):
            time.sleep(0.3)
            before = self.backend(state["pid"])
        if not ok or not before.startswith("idle in transaction|ClientRead|1|"):
            self.report.invalidate(tag, f"estado esperado não obtido: {before}")
            self.lab.control(self.r1, "unpause")
            state["request"].join()
            return
        self.report.obs(tag, f"r1 pausado; backend do r1: estado|espera|travas advisory|idade(s) = {before}")
        self.report.obs(tag, "idle_in_transaction_session_timeout=" + self.lab.sql(
            "SHOW idle_in_transaction_session_timeout;", self.db) + ", sem ajuste por papel para esse parâmetro="
            + self.lab.sql("SELECT NOT EXISTS (SELECT 1 FROM pg_db_role_setting WHERE array_to_string(setconfig, ',') "
                           "LIKE '%idle_in_transaction%');", self.db))
        others_ok = True
        for offset in (0, 5, 10, 15, 20):
            time.sleep(max(0, paused + offset - time.monotonic()))
            sampled = time.monotonic() - paused
            a = self.page(self.r2, state["witness_browser"], realm)
            ready = self.lab.request(self.r2, self.browser(), "GET", "/api/health/ready")
            b = self.page(self.r2, state["other_browser"], self.B)
            frozen = self.lab.raw(self.r1, "GET", "/api/health/live", timeout=2)
            others_ok = others_ok and self.is_session(b, state["other"])
            reason = f" {self.reasons(a)}" if a.status == 503 else ""
            self.report.obs(tag, f"pausa+{sampled:4.1f}s: A em r2 {a.status}{reason} {a.ms}ms; "
                                 f"ready r2 {ready.status} {ready.ms}ms; B em r2 {b.status} {b.ms}ms; "
                                 f"live r1 {frozen.status or 'sem resposta'}")
            if offset == 0:
                in_a = self.login(self.r2, self.r2, state["witness"])[2]
                in_b = self.login(self.r2, self.r2, state["other"])[2]
                reason = f" {self.reasons(in_a)}" if in_a.status == 503 else ""
                self.report.obs(tag, f"login de A em r2 {in_a.status}{reason} {in_a.ms}ms (tentativas da conta: "
                                     f"{self.counter(state['witness'])}); login de B em r2 {in_b.status}")
        after = self.backend(state["pid"])
        held = time.monotonic() - paused
        if after.startswith("idle in transaction|ClientRead|1|"):
            self.report.obs(tag, f"TRAVA MANTIDA: após {held:.0f}s de pausa o backend segue {after}")
        else:
            self.report.obs(tag, f"trava não se manteve: após {held:.0f}s backend={after}")
        self.report.obs(tag, "503 de A em r2 confirmados no PostgreSQL como lock_timeout: "
                             f"{self.lab.lock_timeouts('idp-r2') - timeouts}")
        check(tag, "réplica congelada em A não afeta sessão de B em r2", others_ok)
        self.lab.control(self.r1, "unpause")
        resumed = time.monotonic()
        response = state["request"].join()
        self.report.obs(tag, f"retomado: requisição presa em r1 respondeu {response.status} após {response.ms}ms")
        seconds, attempts = self.recovery(tag, state, resumed)
        check(tag, "após retomar r1, sessão de A volta a 200 em r2 em até 10 s",
              seconds is not None and seconds <= 10, f"{seconds and round(seconds, 2)}s {attempts}")
        self.wait_ready(self.r1, tag)
        check(tag, "r1 retomado aceita a própria sessão",
              self.is_session(self.page(self.r1, state["victim_browser"], realm), state["victim"]))

    def t5_kill(self, frozen):
        check, tag = self.report.check, "T5k" if frozen else "T5b"
        state = self.hold_realm_lock("t5-congelada-morta" if frozen else "t5-morta")
        if frozen:
            self.lab.control(self.r1, "pause")
            if not self.release(tag, state):
                self.lab.control(self.r1, "unpause")
                state["request"].join()
                return
            time.sleep(7)  # além de lock_timeout e statement_timeout
            held = self.backend(state["pid"])
            response = self.page(self.r2, state["witness_browser"], self.A)
            if not held.startswith("idle in transaction|ClientRead|1|"):
                self.report.invalidate(tag, f"r1 congelado sem a trava: {held}")
            self.report.obs(tag, f"antes de matar o contêiner pausado: backend={held}, A em r2 {response.status}")
            killed = time.monotonic()
            self.lab.control(self.r1, "kill")
        else:
            killed = time.monotonic()
            self.lab.control(self.r1, "kill")
            if not self.release(tag, state):
                state["request"].join()
                self.replace_r1()
                return
        seconds, attempts = self.recovery(tag, state, killed)
        check(tag, "SIGKILL em r1 com requisição em curso: r2 volta a atender A em até 10 s",
              seconds is not None and seconds <= 10, f"{seconds and round(seconds, 2)}s {attempts}")
        gone = self.lab.wait_sql(f"SELECT count(*) FROM pg_stat_activity WHERE datname = '{self.db}' "
                                 "AND application_name = 'idp-r1';", "0", self.db, deadline=20)
        check(tag, "conexões do r1 morto somem do banco", gone,
              f"{time.monotonic() - killed:.1f}s após o SIGKILL")
        response = state["request"].join()
        self.report.obs(tag, f"requisição em curso no r1 morto: {response.status or 'sem resposta'}")
        self.replace_r1()

    def replace_r1(self):
        old = self.r1
        self.lab.remove(old)
        self.r1 = self.lab.start_web("r1", self.db)
        self.wait_ready(self.r1, "I1")
        self.identify(self.r1)
        self.report.check("I1", "r1 reintegrado é outra instância (ID, StartedAt, Pid)",
                          self.r1.cid != old.cid and self.r1.started_at != old.started_at
                          and self.r1.pid != old.pid)

    # ---------------------------------------------------------------- T6

    def t6_shutdown(self):
        check, tag, realm = self.report.check, "T6", self.A
        live, gone = self.account(realm, "t6-viva"), self.account(realm, "t6-revogada")
        browser = self.signed_in(self.r1, self.r1, live)
        revoked = self.signed_in(self.r1, self.r1, gone)
        old = revoked.copy()
        self.logout(self.r2, revoked, realm)
        check(tag, "controle: sessão emitida em r1 aceita nas duas",
              all(self.is_session(self.page(w, browser, realm), live) for w in self.both()))
        held = self.lab.held_request(self.r1, f"/realms/{realm}/login")
        leaving, started = self.r1, time.monotonic()
        stop = threading.Thread(target=lambda: self.lab.control(leaving, "stop", "-t", "15"), daemon=True)
        stop.start()
        samples = []
        while stop.is_alive() and time.monotonic() - started < 20:
            ready = self.lab.request(self.r2, self.browser(), "GET", "/api/health/ready")
            session = self.page(self.r2, browser, realm)
            if self.lab.inspect(leaving.cid, "{{.State.Running}}") == "true":
                samples.append((ready.status, self.is_session(session, live)))
            time.sleep(0.2)
        stop.join(20)
        held.close()
        exit_code = self.lab.inspect(leaving.cid, "{{.State.ExitCode}}")
        elapsed = time.monotonic() - started
        self.report.obs(tag, f"SIGTERM em r1 com requisição retida: saída {exit_code} em {elapsed:.1f}s, "
                             f"{len(samples)} amostras em r2 com r1 ainda no ar")
        check(tag, "durante o SIGTERM de r1, r2 mantém ready 200 e aceita a sessão emitida em r1",
              len(samples) >= 3 and all(s == (200, True) for s in samples) and exit_code == "143",
              collections.Counter(samples))
        self.replace_r1()
        check(tag, "r1 novo aceita a sessão válida e recusa a revogada",
              self.is_session(self.page(self.r1, browser, realm), live)
              and self.is_refused(self.page(self.r1, old.copy(), realm)))
        self.pools(self.r1)
        return browser, old, live

    def t6_database(self, browser, old, account):
        check, tag, realm = self.report.check, "T6", self.A
        before = self.counter(account)
        processes = [(w, w.started_at) for w in self.both()]
        self.lab.control_postgres("stop")
        for web in self.both():
            ready = self.lab.request(web, self.browser(), "GET", "/api/health/ready")
            live = self.lab.request(web, self.browser(), "GET", "/api/health/live")
            session = self.page(web, browser.copy(), realm)
            post = self.browser()
            self.form(web, post, realm)
            check(tag, f"banco parado: {web.slot} ready 503, live 200", (ready.status, live.status) == (503, 200),
                  (ready.status, live.status))
            self.report.obs(tag, f"banco parado: {web.slot} sessão {session.status} {self.reasons(session)} "
                                 f"{session.ms}ms")
            check(tag, f"banco parado: {web.slot} não entrega sessão", session.status == 503, session.status)
        returned = time.monotonic()
        self.lab.control_postgres("start")
        for web, started_at in processes:
            self.wait_ready(web, tag)
            check(tag, f"banco de volta: {web.slot} ready 200 sem reiniciar o processo",
                  web.started_at == started_at, f"{time.monotonic() - returned:.1f}s")
        for web in self.both():
            check(tag, f"banco de volta: {web.slot} aceita a válida e recusa a revogada",
                  self.is_session(self.page(web, browser, realm), account)
                  and self.is_refused(self.page(web, old.copy(), realm)))
        check(tag, "tentativas preservadas na queda do banco", self.counter(account) == before,
              (before, self.counter(account)))

    # ---------------------------------------------------------------- execução

    def run(self):
        done = self.report.phases.append  # só a fase que terminou; o shell exige o percurso inteiro
        self.setup()
        self.negative_control()
        if self.report.failed or self.report.invalid:
            raise Abort("controle negativo não discriminou: a jornada não teria valor")
        done("I2")
        self.start_pair()
        for web in self.both():
            self.identify(web)
        self.report.check("I1", "duas instâncias distintas (ID e Pid)",
                          self.r1.cid != self.r2.cid and self.r1.pid != self.r2.pid)
        self.t1()
        done("T1")
        for web in self.both():
            self.pools(web)
        self.t2()
        done("T2")
        self.t3()
        done("T3")
        for web in self.both():
            self.identify(web)
            self.pools(web)
        self.t4a()
        done("T4a")
        self.t7()
        done("T7")
        self.t5_freeze()
        done("T5")
        IdleTimeoutTrial(self).run()  # descarta a variante e devolve o par ao banco principal
        done("T5t")
        for web in self.both():
            self.identify(web)
        self.t5_kill(frozen=False)
        done("T5b")
        self.t5_kill(frozen=True)
        done("T5k")
        self.t6_database(*self.t6_shutdown())
        done("T6")
        webs, database = self.lab.secrets_clean()
        self.report.check("SEG", "senhas, tokens e CSRF ausentes dos logs de web e do PostgreSQL",
                          (webs, database) == (0, 0), (webs, database))
        done("SEG")
        self.report.check("I1", "toda resposta atribuída só à réplica esperada",
                          self.lab.correlated > 0 and not self.lab.misattributed,
                          f"{self.lab.correlated} atribuídas, {self.lab.misattributed} divergentes")
        done("I1")


def main():
    image, pg_image, root, out, run_id = sys.argv[1:6]
    quiet_tracebacks()
    report = Report()
    lab = Lab(report, run_id, image, pg_image, root, out)
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)
    for signum in signals:
        signal.signal(signum, lambda number, _: sys.exit(128 + number))
    report.info("AMB", f"rodada {run_id}, rótulo {LABEL}={run_id}, origem lógica {ORIGIN}")
    signal.alarm(JOURNEY_S)
    try:
        Journey(lab).run()
    except SystemExit:
        report.invalidate("PREP", "rodada interrompida por sinal ou prazo: não vale como resultado")
        raise
    except Exception as error:  # só fase, tipo, código e local: a mensagem pode carregar dado externo
        report.invalidate("PREP", f"preparo interrompido: {describe(error)}")
    finally:
        signal.alarm(0)
        for signum in signals:  # o fechamento tem prazo próprio e não é interrompido no meio
            signal.signal(signum, signal.SIG_IGN)
        lab.close()
        report.info("FIM", f"PASS={report.passed} FAIL={report.failed} INVALID={report.invalid}")
        if report.lost:
            report.invalidate("PREP", "saída da rodada perdida")
        lab.save_summary("jornada")
    return 1 if report.failed or report.invalid or report.lost else 0


if __name__ == "__main__":
    raise SystemExit(main())
