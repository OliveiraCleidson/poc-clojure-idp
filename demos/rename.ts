import { Readable } from "node:stream";
import { RealmAdminServiceServiceException, RenameRealmCommand } from "@poc-idp/admin-client";
import { client, report } from "./sdk.ts";

type Input = { origin: string; master: string; target: string; session: string; csrf: string; name: string; mode: string };
const keys = ["origin", "master", "target", "session", "csrf", "name", "mode"];
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const expectedOrigin = "https://127.0.0.1:18443";
class InjectedLostResponse extends Error {}

function validate(value: unknown): Input {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error();
  const record = value as Record<string, unknown>;
  if (Object.keys(record).sort().join("\0") !== [...keys].sort().join("\0") ||
      keys.some(key => typeof record[key] !== "string")) throw new Error();
  const input = record as Input;
  if (input.origin !== expectedOrigin || !uuidPattern.test(input.master) || !uuidPattern.test(input.target) ||
      input.master === input.target || !/^[A-Za-z0-9_-]{43}$/.test(input.session) ||
      !/^[A-Za-z0-9_-]{43}$/.test(input.csrf) || !["ok", "forbidden", "lost"].includes(input.mode)) throw new Error();
  return input;
}

async function stdinJson(): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
}

async function run(input: Input): Promise<string> {
  const sdk = client(input.origin, input.master, {
    rename: { session: input.session, csrf: input.csrf, targetRealm: input.target },
  });
  const handler = sdk.config.requestHandler;
  const originalHandle = handler.handle;
  let calls = 0;
  let injected: InjectedLostResponse | undefined;
  handler.handle = async function (this: typeof handler, request, options) {
    if (request.protocol !== "https:" || request.hostname !== "127.0.0.1" || request.port !== 18443 ||
        request.path !== `/realms/${input.master}/installation/realms/${input.target}/rename` || request.method !== "POST")
      throw new Error();
    calls += 1;
    const result = await originalHandle.call(this, request, options);
    if (input.mode === "lost" && result.response.statusCode === 200) {
      for await (const _chunk of result.response.body as Readable) { /* discard without inspecting bytes */ }
      injected = new InjectedLostResponse();
      throw injected;
    }
    return result;
  };
  try {
    try {
      const result = await sdk.send(new RenameRealmCommand({
        masterRealmId: input.master,
        targetRealmId: input.target,
        csrfToken: input.csrf,
        name: input.name,
      }));
      if (input.mode !== "ok" || result.changed !== true || result.$metadata.httpStatusCode !== 200 ||
          !result.correlationId || !uuidPattern.test(result.correlationId) || calls !== 1) throw new Error();
      return result.correlationId;
    } catch (error) {
      if (input.mode === "lost" && injected !== undefined && error === injected && calls === 1) return "lost";
      if (input.mode === "forbidden" && error instanceof RealmAdminServiceServiceException && calls === 1) {
        const safe = report(error);
        if ("code" in safe && safe.status === 403 && safe.code === "forbidden" && safe.correlationId && uuidPattern.test(safe.correlationId))
          return safe.correlationId;
      }
      throw new Error();
    }
  } finally {
    await sdk.destroy();
  }
}

try {
  const result = await run(validate(await stdinJson()));
  process.stdout.write(`${result}\n`);
} catch {
  process.exitCode = 1;
}
