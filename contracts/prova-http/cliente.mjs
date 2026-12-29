// Cliente da prova de consumo: usa a SDK instalada por pacote.sh no consumidor indicado, sem adaptar erros, e só envia
// a 127.0.0.1:<porta>. Um JSON por linha: pedidos (com a sessão sintética) em stdin, respostas em stdout. Nada vai a
// disco ou log. Quem o inicia é test/poc_idp/sdk_http_proof.clj.
// Uso: node cliente.mjs <diretório do consumidor> <porta>
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { join, sep } from "node:path";
import { createInterface } from "node:readline";

const HOST = "127.0.0.1";
const PRAZO_MS = 10_000;
const PRAZO_TOTAL_MS = 300_000;
const ERROS_TIPADOS = ["InvalidRequest", "Unauthenticated", "Forbidden", "NotFound"];

// stdout é do protocolo: nenhum aviso de biblioteca pode entrar nele.
for (const nivel of ["log", "info", "warn", "error", "debug", "trace"]) console[nivel] = () => {};
const responder = (mensagem) => process.stdout.write(`${JSON.stringify(mensagem)}\n`);

function carregar(consumidor) {
  const raiz = realpathSync(consumidor);
  const doConsumidor = createRequire(join(raiz, "package.json"));
  const dentro = (caminho, pacote) => {
    const real = realpathSync(caminho);
    if (!real.startsWith(join(raiz, "node_modules", pacote) + sep)) {
      throw Object.assign(new Error("pacote de fora do consumidor"), { name: "PacoteForaDoConsumidor" });
    }
    return real;
  };
  const entrada = dentro(doConsumidor.resolve("@poc-idp/admin-client"), join("@poc-idp", "admin-client"));
  // O mesmo transporte que a SDK usaria, resolvido a partir dela.
  const daSdk = createRequire(entrada);
  const transporte = dentro(daSdk.resolve("@smithy/node-http-handler"), join("@smithy", "node-http-handler"));
  return { entrada, sdk: daSdk(entrada), NodeHttpHandler: daSdk(transporte).NodeHttpHandler };
}

// Confere destino, método e rota do realm da sessão antes de pôr o cookie e enviar.
function guardar({ NodeHttpHandler }, porta, { sessao, desvio }, falha, contagem) {
  const portaEsperada = desvio === "porta" ? porta + 1 : porta;
  const real = new NodeHttpHandler({ connectionTimeout: 3_000, requestTimeout: PRAZO_MS, throwOnRequestTimeout: true });
  return {
    async handle(pedido, opcoes) {
      contagem.chamadas += 1;
      const destinoFixo =
        pedido.protocol === "http:" &&
        pedido.hostname === HOST &&
        pedido.port === portaEsperada &&
        pedido.method === "GET" &&
        pedido.path === `/realms/${sessao.realm}/admin/users` &&
        !pedido.username &&
        !pedido.password;
      if (!destinoFixo) throw Object.assign(new Error("destino recusado"), { name: "DestinoRecusado" });
      if (sessao.token) pedido.headers = { ...pedido.headers, cookie: `idp_session_${sessao.realm}=${sessao.token}` };
      if (falha) throw falha;
      contagem.enviadas += 1;
      return real.handle(pedido, opcoes);
    },
    destroy: () => real.destroy(),
  };
}

const tiposPreservados = (pagina) =>
  [pagina.total, pagina.limit, pagina.offset].every(Number.isSafeInteger) &&
  Array.isArray(pagina.users) &&
  pagina.users.every(
    (u) =>
      typeof u.id === "string" &&
      typeof u.email === "string" &&
      typeof u.active === "boolean" &&
      typeof u.created_at === "string",
  );

async function executar(ambiente, porta, comando) {
  const { sdk } = ambiente;
  const { caso, entrada, desvio } = comando;
  const contagem = { chamadas: 0, enviadas: 0 };
  const falha = comando.falha ? Object.assign(new Error("falha injetada"), { name: "TimeoutError" }) : null;
  const cliente = new sdk.RealmAdminServiceClient({
    endpoint: `http://${desvio === "host" ? "localhost" : HOST}:${porta}`,
    maxAttempts: 1,
    requestHandler: guardar(ambiente, porta, comando, falha, contagem),
  });
  try {
    const saida = await cliente.send(new sdk.ListRealmUsersCommand(entrada), {
      abortSignal: AbortSignal.timeout(PRAZO_MS),
    });
    const { $metadata, correlationId, ...pagina } = saida;
    return {
      caso,
      ok: true,
      status: $metadata.httpStatusCode,
      attempts: $metadata.attempts,
      correlationId: correlationId ?? null,
      saida: pagina,
      tipos: tiposPreservados(pagina),
      ...contagem,
    };
  } catch (erro) {
    // Só campos escolhidos: nunca o erro inteiro, a mensagem, o pedido ou cabeçalhos além da correlação.
    const resposta = erro.$response;
    return {
      caso,
      ok: false,
      nome: erro.name,
      classeTipada: ERROS_TIPADOS.some((classe) => erro instanceof sdk[classe]),
      classeBase: erro instanceof sdk.RealmAdminServiceServiceException,
      status: erro.$metadata?.httpStatusCode ?? null,
      attempts: erro.$metadata?.attempts ?? null,
      codigo: erro.error?.code ?? null,
      correlationId: erro.correlationId ?? null,
      resposta: resposta
        ? { status: resposta.statusCode, correlationId: resposta.headers?.["x-correlation-id"] ?? null }
        : null,
      temDados: erro.users !== undefined || erro.total !== undefined,
      ...contagem,
    };
  } finally {
    cliente.destroy();
  }
}

async function principal() {
  const [consumidor, textoDaPorta] = process.argv.slice(2);
  const porta = Number(textoDaPorta);
  let ambiente;
  try {
    if (!Number.isInteger(porta) || porta < 1 || porta > 65_535) throw new RangeError("porta inválida");
    ambiente = carregar(consumidor);
  } catch (erro) {
    responder({ pronto: false, nome: erro.name, codigo: erro.code ?? null });
    process.exitCode = 2;
    return;
  }
  responder({ pronto: true, sdk: ambiente.entrada });
  for await (const linha of createInterface({ input: process.stdin })) {
    responder(await executar(ambiente, porta, JSON.parse(linha)));
  }
}

setTimeout(() => process.exit(3), PRAZO_TOTAL_MS).unref();
// A causa não é impressa: uma falha de leitura poderia repetir a linha com a sessão.
principal().catch(() => {
  process.exitCode = 1;
});
