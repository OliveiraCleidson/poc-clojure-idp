import * as sdk from "@poc-idp/admin-client";
import { config, privateValue, required, uuid } from "./common.ts";
import { client, report, serviceToken } from "./sdk.ts";

const { endpoint, realm, issuer } = config();
const application = uuid(required("APPLICATION"));
const token = serviceToken(issuer, required("SERVICE"), () => privateValue(required("SECRET_FILE")), required("SCOPE"));
const api = client(endpoint, realm, { app: application, token });
const base = { realm, application };
const page = { ...base, limit: Number(process.env.LIMIT ?? 10), offset: Number(process.env.OFFSET ?? 0) };
const write = () => ({ ...base, idempotencyKey: uuid(required("REQUEST_ID")) });
const user = () => ({ ...write(), user: uuid(required("USER_ID")) });
const invitation = () => ({ ...write(), invitation: uuid(required("INVITATION")) });

async function run(action: string) {
  switch (action) {
    case "get": return api.send(new sdk.GetApplicationCommand(base));
    case "rename": return api.send(new sdk.RenameApplicationCommand({ ...write(), name: required("APP_NAME") }));
    case "users": return api.send(new sdk.ListApplicationUsersCommand(page));
    case "grant": return api.send(new sdk.GrantAccessCommand(user()));
    case "revoke": return api.send(new sdk.RevokeAccessCommand(user()));
    case "invite": return api.send(new sdk.InviteUserCommand(user()));
    case "invitations": return api.send(new sdk.ListInvitationsCommand(page));
    case "cancel": return api.send(new sdk.CancelInvitationCommand(invitation()));
    case "resend": return api.send(new sdk.ResendInvitationCommand(invitation()));
    case "events": return api.send(new sdk.ListApplicationEventsCommand(page));
    default: throw new Error("Ação inválida");
  }
}
try {
  for (const action of process.argv.length > 2 ? process.argv.slice(2) : ["get"]) {
    const { $metadata, ...result } = await run(action);
    console.log(JSON.stringify(result, (key, value) => key === "email" ? undefined : value));
  }
} catch (error) {
  console.error(report(error));
  process.exitCode = 1;
} finally { api.destroy(); }
