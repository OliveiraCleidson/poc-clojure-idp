import { ListRealmUsersCommand } from "@poc-idp/admin-client";
import { config, privateValue, required } from "./common.ts";
import { client, report } from "./sdk.ts";

const { endpoint, realm } = config();
const sdk = client(endpoint, realm, { session: privateValue(required("SESSION_FILE")) });
try {
  const result = await sdk.send(new ListRealmUsersCommand({
    realm, limit: Number(process.env.LIMIT ?? 10), offset: Number(process.env.OFFSET ?? 0), q: process.env.SEARCH,
  }));
  const { limit, offset, total, correlationId, users } = result;
  console.log({ limit, offset, total, correlationId, ids: users?.map(u => u.id) });
} catch (error) {
  console.error(report(error));
  process.exitCode = 1;
} finally { sdk.destroy(); }
