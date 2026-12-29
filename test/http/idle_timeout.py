"""Variante do T5: idle_in_transaction_session_timeout=5s só no par (idp_runtime, banco descartável).

Intervenção e retorno sobre uma cópia própria do banco; o controle com prazo zero é o T5 da jornada. Os 5s são
hipótese experimental, não configuração proposta. Bootstrap, CLI, migrador, grants e produto não mudam.
"""
import time

from lab import Abort, Background, Tx, describe

DB = "idp_t5"
PARAM = "idle_in_transaction_session_timeout"
KILLED = "terminating connection due to idle-in-transaction timeout"
# Sonda só nesta cópia: roda na própria sessão do pool e registra no log apenas PID, application_name, valor e
# origem. RAISE LOG sai na hora, mesmo que a transação seja depois desfeita. Só vê quem escreve em realm_sessions.
PROBE = """
CREATE SCHEMA sonda;
CREATE FUNCTION sonda.observa() RETURNS trigger LANGUAGE plpgsql AS $f$
DECLARE v_valor text; v_origem text;
BEGIN
    SELECT setting, source INTO v_valor, v_origem FROM pg_catalog.pg_settings
     WHERE name = 'idle_in_transaction_session_timeout';
    RAISE LOG 'sonda-idle pid=% app=% valor_ms=% origem=%',
        pg_backend_pid(), current_setting('application_name'), v_valor, v_origem;
    RETURN NEW;
END $f$;
CREATE TRIGGER sonda_idle BEFORE INSERT OR UPDATE ON public.realm_sessions
    FOR EACH ROW EXECUTE FUNCTION sonda.observa();
"""


class IdleTimeoutTrial:
    def __init__(self, journey):
        self.j, self.lab, self.report = journey, journey.lab, journey.report
        self.tag = "T5t"

    def check(self, label, ok, detail=""):
        return self.report.check(self.tag, label, ok, detail)

    def obs(self, text):
        self.report.obs(self.tag, text)

    # ---------------------------------------------------------------- configuração

    def role_settings(self, db):
        rows = self.lab.sql(
            "SELECT r.rolname || ' ' || unnest(s.setconfig) FROM pg_db_role_setting s "
            "JOIN pg_roles r ON r.oid = s.setrole JOIN pg_database d ON d.oid = s.setdatabase "
            f"WHERE d.datname = '{db}';", "postgres")
        return set(rows.splitlines())

    def alter(self, clause):
        """Muda só este parâmetro, só neste par, e renova os dois pools."""
        self.j.stop_pair()
        self.lab.sql(f"ALTER ROLE idp_runtime IN DATABASE {DB} {clause};", "postgres")
        self.j.start_pair()

    def observe(self, moment, browser, value, source):
        """Valor e origem dentro do pool de cada JVM, pela sonda."""
        for web in self.j.both():
            mark = len(self.lab.probes())
            response = self.j.page(web, browser, self.j.A)
            seen = [p for p in self.lab.probes()[mark:] if p[1] == web.app]
            self.check(f"{moment}: pool de {web.name} com valor {value} ms, origem {source}",
                       response.status == 200 and bool(seen) and all(p[2:] == (value, source) for p in seen),
                       f"sessão {response.status}; " + " ".join(f"pid={p[0]} {p[2]}ms/{p[3]}" for p in seen))

    # ---------------------------------------------------------------- barreira comum

    def freeze(self, label):
        """r1 para na transação com a trava do realm, é pausado e a linha é liberada."""
        state = self.j.hold_realm_lock(label)
        if not state["pid"]:  # sem um backend próprio não há pausa nem consulta por PID; o GET já enviado é só aguardado
            self.abandon("variante", state["waiting"], state["barrier"], state["request"])
        self.lab.control(self.j.r1, "pause")
        if not self.j.release(self.tag, state):
            raise Abort("variante: barreira não obtida")
        backend = self.j.backend(state["pid"])
        if not backend.startswith("idle in transaction|ClientRead|1|"):
            time.sleep(0.2)
            backend = self.j.backend(state["pid"])
        if not backend.startswith("idle in transaction|ClientRead|1|"):
            raise Abort(f"variante: estado esperado não obtido: {backend}")
        state["idle_since"] = float(self.lab.sql(
            f"SELECT coalesce((SELECT extract(epoch FROM state_change) FROM pg_stat_activity "
            f"WHERE pid = {state['pid']}), 0);", DB))
        self.obs(f"r1 pausado; pid {state['pid']} estado|espera|travas advisory|idade(s) = {backend}")
        return state

    def abandon(self, what, reason, barrier, request):
        """Barreira sem backend próprio: registra o motivo, encerra a Tx própria, aguarda o único pedido e aborta."""
        message = f"{what}: barreira não obtida ({reason})"
        self.report.invalidate(self.tag, message)
        for step in (lambda: barrier.run("COMMIT;"), barrier.close, request.join):
            try:
                step()
            except Exception as error:  # o encerramento segue e o motivo da barreira prevalece
                self.report.info(self.tag, f"{what}, encerramento da barreira: {describe(error)}")
        raise Abort(message)

    def alive(self, pid):
        return self.lab.sql(f"SELECT count(*) FROM pg_stat_activity WHERE pid = {pid};", DB) == "1"

    def paused(self):
        return self.lab.inspect(self.j.r1.cid, "{{.State.Paused}}") == "true"

    def controls(self, state, moment):
        b = self.j.page(self.j.r2, state["other_browser"], self.j.B)
        ready = self.lab.request(self.j.r2, self.j.browser(), "GET", "/api/health/ready")
        self.check(f"{moment}: B em r2 200 com a própria identidade",
                   self.j.is_session(b, state["other"]), f"{b.status} {b.ms}ms")
        self.obs(f"{moment}: ready r2 {ready.status} {ready.ms}ms")

    # ---------------------------------------------------------------- passos da intervenção

    def normal_traffic(self, browser):
        logins = [self.j.login(w, w, self.j.account(self.j.A, f"t5t-normal-{w.slot}"))[2].status
                  for w in self.j.both()]
        self.check("com 5s, tráfego normal: login 303 e sessão 200 nas duas",
                   logins == [303, 303] and all(self.j.page(w, browser, self.j.A).status == 200
                                                for w in self.j.both()), logins)
        before = {w.app: self.lab.pool_pids(w.app, DB) for w in self.j.both()}
        time.sleep(8)
        after = {w.app: self.lab.pool_pids(w.app, DB) for w in self.j.both()}
        self.check("conexões ociosas fora de transação sobrevivem a 8s com prazo de 5s",
                   all(before.values()) and all(before[a] <= after[a] for a in before),
                   {a: sorted(before[a]) for a in before})
        mark = len(self.lab.probes())
        statuses = [self.j.page(w, browser, self.j.A).status for w in self.j.both()]
        reused = self.lab.probes()[mark:]
        self.check("após a ociosidade, as mesmas conexões atendem",
                   statuses == [200, 200] and {p[1] for p in reused} == set(before)  # sonda de cada aplicação
                   and all(p[0] in before.get(p[1], ()) for p in reused),
                   [(p[1], p[0]) for p in reused])

    def short_pause(self):
        state = self.freeze("t5t-curta")
        time.sleep(2)
        still = self.j.backend(state["pid"])
        self.lab.control(self.j.r1, "unpause")
        response = state["request"].join()
        killed = self.lab.server_event(state["pid"], KILLED)
        self.check("pausa curta (cerca de 2s): pedido conclui com 200 e identidade",
                   still.startswith("idle in transaction") and self.j.is_session(response, state["victim"]),
                   f"{response.status} após {response.ms}ms, antes de retomar: {still}")
        self.check("pausa curta: renovação confirmada no banco, conexão mantida e sem encerramento",
                   self.j.last_seen(state["digest"]) != state["seen"] and killed is None
                   and str(state["pid"]) in self.lab.pool_pids("idp-r1", DB), f"pid {state['pid']}")

    def long_pause_read(self):
        self.tag = "T5t-GET"  # evidência própria no resumo, à parte do restante do T5t
        events = self.lab.sql("SELECT count(*) FROM user_admin_events;", DB)
        state = self.freeze("t5t-longa")
        pid, probes, recovered, victim = state["pid"], [], None, state["victim"]
        owned = (self.j.sessions(victim), self.j.counter(victim))  # o pedido preso ainda não gravou nada visível
        self.controls(state, "com o detentor ainda ocioso")
        end = time.monotonic() + 30
        while time.monotonic() < end:
            offset = float(self.lab.sql("SELECT extract(epoch FROM clock_timestamp());", DB)) - state["idle_since"]
            response = self.j.page(self.j.r2, state["witness_browser"], self.j.A)
            reason = self.j.reasons(response) if response.status == 503 else ""
            probes.append((offset, response.status, response.ms, reason))
            self.obs(f"A em r2 pedido aos {offset:4.1f}s de ociosidade: {response.status} {reason} {response.ms}ms")
            if self.j.is_session(response, state["witness"]):
                recovered = offset + response.ms / 1000
                break
            time.sleep(0.25)
        still_paused, gone = self.paused(), not self.alive(pid)
        killed = self.lab.server_event(pid, KILLED)
        since = killed - state["idle_since"] if killed else None
        self.check("PostgreSQL encerrou o detentor por ociosidade em transação",
                   since is not None and 4.5 <= since <= 7 and gone,
                   f"pid {pid}, motivo no log: {KILLED!r}, {since and round(since, 2)}s após ficar ocioso")
        self.check("A volta a responder em r2 com r1 ainda pausado",
                   recovered is not None and still_paused and gone and recovered <= 10,
                   f"200 aos {recovered and round(recovered, 2)}s de ociosidade, paused={still_paused}")
        self.obs(f"503 antes da recuperação: {sum(p[1] == 503 for p in probes)}")
        self.controls(state, "após a liberação, r1 pausado")

        self.lab.control(self.j.r1, "unpause")
        response = state["request"].join()
        reason = self.j.reasons(response) if response.status == 503 else ""
        self.obs(f"log da réplica para o pedido interrompido: {self.lab.log_events(response)}")
        self.check("pedido interrompido: 503 database_failure correlacionado, sem cookie",
                   self.lab.unavailable_response(response),
                   f"{response.status} {reason} após {response.ms}ms, {response.correlation}")
        self.check("sem efeito parcial: linha da sessão, sessões, tentativas e eventos inalterados",
                   self.j.last_seen(state["digest"]) == state["seen"]
                   and (self.j.sessions(victim), self.j.counter(victim)) == owned
                   and self.lab.sql("SELECT count(*) FROM user_admin_events;", DB) == events)
        self.j.wait_ready(self.j.r1, self.tag)
        mark = len(self.lab.probes())
        following = self.j.page(self.j.r1, state["victim_browser"], self.j.A)  # sem nova tentativa
        after = [p for p in self.lab.probes()[mark:] if p[1] == "idp-r1"]
        pool = self.lab.pool_pids("idp-r1", DB)
        self.check("r1 retomado: a próxima consulta responde 200 com a identidade",
                   self.j.is_session(following, victim), following.status)
        self.check("recuperação em PID distinto do encerrado, fora do pool o antigo, mesmo valor e origem",
                   str(pid) not in pool and 0 < len(pool) <= 4 and bool(after)
                   and all(p[0] != str(pid) and p[2:] == ("5000", "database user") for p in after),
                   f"saiu {pid}; pool {sorted(pool)}; sonda " + " ".join(f"{p[0]}:{p[2]}/{p[3]}" for p in after))

    def long_pause_write(self, browser_r2, owner):
        """Login preso depois da trava do realm, na inserção da sessão: a escrita não pode parecer concluída."""
        self.tag = "T5t-POST"
        account = self.j.account(self.j.A, "t5t-escrita")
        client = self.j.browser()
        self.j.form(self.j.r1, client, self.j.A)
        events = self.lab.sql("SELECT count(*) FROM user_admin_events;", DB)
        barrier = Tx(self.lab, DB)
        blocker = int(barrier.run("SELECT pg_backend_pid();")[-1])
        barrier.run(f"BEGIN; SELECT 1 FROM realm_users WHERE id = '{account.uid}' FOR UPDATE;")
        post = Background(self.lab, lambda: self.j.post_login(self.j.r1, client, account, attribute=False, timeout=90))
        pid, end = 0, time.monotonic() + 5
        while pid == 0 and time.monotonic() < end:
            pid = self.j.blocked_backend(self.j.r1, blocker)
        if not pid:  # sem um backend próprio não há pausa nem consulta por PID; o POST já enviado é só aguardado
            reason = "espera alheia ou ambígua" if pid is None else "espera não observada"
            self.abandon("login preso", reason, barrier, post)
        observed = time.monotonic()
        waiting = self.j.backend(pid)
        self.lab.control(self.j.r1, "pause")
        barrier.run("COMMIT;")
        held = time.monotonic() - observed
        barrier.close()
        backend = self.j.backend(pid)
        if waiting.split("|")[2:3] != ["1"] or held >= 1.5 or not backend.startswith("idle in transaction"):
            raise Abort(f"login preso: barreira não obtida ({waiting}; {held:.2f}s; {backend})")
        self.report.info(self.tag, f"login em r1 (pid {pid}) esperou a linha com a trava do realm: {waiting}; "
                                   f"liberada {held:.2f}s depois, backend {backend}")
        end = time.monotonic() + 15
        while self.alive(pid) and time.monotonic() < end:
            time.sleep(0.2)
        response = self.j.page(self.j.r2, browser_r2, self.j.A)
        self.check("login preso: detentor encerrado e A atendida em r2 com r1 pausado",
                   not self.alive(pid) and self.paused() and response.status == 200
                   and self.lab.server_event(pid, KILLED) is not None, response.status)
        self.lab.control(self.j.r1, "unpause")
        result = post.join()
        reason = self.j.reasons(result) if result.status == 503 else ""
        self.obs(f"log da réplica para o login interrompido: {self.lab.log_events(result)}")
        self.check("login interrompido: 503 database_failure correlacionado, sem cookie de sessão",
                   self.lab.unavailable_response(result) and not client.value(f"idp_session_{self.j.A}"),
                   f"{result.status} {reason} após {result.ms}ms, {result.correlation}")
        self.check("login interrompido: nenhuma sessão e nenhum evento",
                   self.j.sessions(account) == 0
                   and self.lab.sql("SELECT count(*) FROM user_admin_events;", DB) == events)
        self.check("login interrompido: exatamente uma tentativa, consumida antes da transação",
                   self.j.counter(account) == 1, self.j.counter(account))
        self.j.wait_ready(self.j.r1, self.tag)
        following = self.j.page(self.j.r1, browser_r2, self.j.A)
        pool = self.lab.pool_pids("idp-r1", DB)
        self.check("login interrompido: a próxima consulta em r1 responde 200, sem o backend encerrado",
                   self.j.is_session(following, owner) and bool(pool) and str(pid) not in pool,
                   f"{following.status}; saiu {pid}, pool {sorted(pool)}")

    def probe_control(self, browser):
        """JDBC divergente em r2: a sonda tem de ver o que um psql do mesmo papel não vê."""
        self.lab.remove(self.j.r2)
        self.j.r2 = self.lab.start_web("r2", DB, options=f"-c {PARAM}=7s")
        self.j.wait_ready(self.j.r2, self.tag)
        mark = len(self.lab.probes())
        response = self.j.page(self.j.r2, browser, self.j.A)
        seen = [p for p in self.lab.probes()[mark:] if p[1] == "idp-r2"]
        outside = self.lab.effective("idp_runtime", DB)
        self.check("controle da sonda: detecta 7000 ms de origem client no pool; psql do papel vê 5000",
                   response.status == 200 and bool(seen) and all(p[2:] == ("7000", "client") for p in seen)
                   and outside == "5000|database user",
                   f"sonda {[p[2:] for p in seen]}, psql {outside}")
        self.lab.remove(self.j.r2)
        self.j.r2 = self.lab.start_web("r2", DB)
        self.j.wait_ready(self.j.r2, self.tag)

    def return_control(self):
        state = self.freeze("t5t-retorno")
        paused_at, samples = time.monotonic(), []
        for offset in (0, 7, 14):
            time.sleep(max(0, paused_at + offset - time.monotonic()))
            backend = self.j.backend(state["pid"])
            a = self.j.page(self.j.r2, state["witness_browser"], self.j.A)
            samples.append((backend.startswith("idle in transaction|ClientRead|1|"), a.status))
            self.obs(f"retorno, pausa+{offset}s: backend={backend}; A em r2 {a.status} {a.ms}ms")
            self.controls(state, f"retorno, pausa+{offset}s")
        self.check("retorno com base zero: trava retida além de 5s até a retomada",
                   samples == [(True, 503)] * 3 and self.paused()
                   and self.lab.server_event(state["pid"], KILLED) is None, samples)
        self.lab.control(self.j.r1, "unpause")
        resumed = time.monotonic()
        response = state["request"].join()
        seconds, attempts = self.j.recovery(self.tag, state, resumed)
        self.check("retorno: retomado, o pedido conclui e A volta em r2",
                   self.j.is_session(response, state["victim"]) and seconds is not None and seconds <= 10
                   and self.j.last_seen(state["digest"]) != state["seen"],
                   f"pedido {response.status} após {response.ms}ms; r2 {attempts}")
        self.j.wait_ready(self.j.r1, self.tag)

    # ---------------------------------------------------------------- ciclo

    def run(self):
        j, lab = self.j, self.lab
        main = j.db
        main_settings = self.role_settings(main)
        j.stop_pair()
        j.clone(DB)
        lab.sql(PROBE, DB)
        initial = self.role_settings(DB)
        explicit = [s for s in initial if s.startswith(f"idp_runtime {PARAM}=")]
        effective = lab.effective("idp_runtime", DB)
        self.report.info(self.tag, f"par (idp_runtime, {DB}): valor|origem inicial {effective}, "
                                   f"ajuste explícito no par: {explicit or 'não'}")
        j.db = DB
        j.start_pair()

        # estado que o recuo tem de preservar
        kept = j.account(j.A, "t5t-valida")
        revoked = j.account(j.A, "t5t-revogada")
        limited = j.account(j.A, "t5t-tentativas")
        valid = j.signed_in(j.r1, j.r2, kept)
        leaving = j.signed_in(j.r1, j.r1, revoked)
        old = leaving.copy()
        j.logout(j.r2, leaving, j.A)
        for web in j.both():
            j.login(web, web, limited, "senha-errada")
        self.observe("base", valid, "0", "default")

        self.alter(f"SET {PARAM} = '5s'")
        self.observe("intervenção", valid, "5000", "database user")
        others = {f"{role}@{db}": lab.effective(role, db)
                  for role, db in (("idp_migrator", DB), ("idp_admin", DB), ("idp_runtime", main))}
        self.check("migrador, administração e o banco principal sem o ajuste",
                   set(others.values()) == {"0|default"}, others)
        lab.cli("idp_migrator", DB, "migrate")
        lab.cli("idp_admin", DB, "realm", "list")
        self.report.info(self.tag, "migrate e realm list concluíram no banco da variante")

        self.normal_traffic(valid)
        self.short_pause()
        self.long_pause_read()
        self.long_pause_write(valid, kept)
        self.tag = "T5t"
        self.probe_control(valid)

        # recuo: restaura o valor anterior, ou RESET só deste parâmetro se era herdado
        self.alter(f"SET {PARAM} = '{explicit[0].split('=', 1)[1]}'" if explicit else f"RESET {PARAM}")
        self.check("recuo: configurações dos papéis iguais às iniciais", self.role_settings(DB) == initial,
                   sorted(initial ^ self.role_settings(DB)) or "sem diferença")
        self.observe("retorno", valid, "0", "default")
        self.check("recuo: sessão válida 200 e revogada 303 nas duas",
                   all(j.is_session(j.page(w, valid.copy(), j.A), kept) and j.is_refused(j.page(w, old.copy(), j.A))
                       for w in j.both()))
        self.check("recuo: contador de tentativas preservado", j.counter(limited) == 2, j.counter(limited))
        self.return_control()

        j.stop_pair()
        lab.sql(f"DROP DATABASE {DB};", "postgres")
        j.db = main
        self.check("variante descartada; ajustes do banco principal inalterados",
                   self.role_settings(main) == main_settings
                   and lab.sql(f"SELECT count(*) FROM pg_database WHERE datname = '{DB}';", "postgres") == "0")
        j.start_pair()
