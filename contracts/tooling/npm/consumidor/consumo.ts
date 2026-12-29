// Só conferência de tipos (noEmit): nada aqui roda e nenhuma requisição é emitida.
import {
  ListRealmUsersCommand,
  type ListRealmUsersCommandOutput,
  RealmAdminServiceClient,
} from "@poc-idp/admin-client";

const client = new RealmAdminServiceClient({ endpoint: "http://127.0.0.1:1" });
const command = new ListRealmUsersCommand({
  realm: "11111111-2222-4333-8444-555555555555",
  q: "ana",
  limit: 20,
  offset: 0,
});

export async function consultar(): Promise<[number | undefined, string | undefined]> {
  const saida: ListRealmUsersCommandOutput = await client.send(command);
  return [saida.total, saida.users?.[0]?.created_at];
}

// Se os tipos da SDK virarem `any`, a diretiva fica sem erro para suprimir e a conferência reprova.
// @ts-expect-error limit é número
new ListRealmUsersCommand({ realm: "x", limit: "20" });
