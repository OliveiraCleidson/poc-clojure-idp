$version: "2"
namespace poc.idp.contracts

use smithy.api#documentation
use smithy.api#error
use smithy.api#http
use smithy.api#httpError
use smithy.api#httpHeader
use smithy.api#httpLabel
use smithy.api#length
use smithy.api#httpQuery
use smithy.api#required
use smithy.api#sensitive
use smithy.api#readonly

@documentation("Administração humana do realm e gestão delegada por aplicação.")
service RealmAdminService {
    version: "1.0"
    operations: [ListRealmUsers,
        GetApplication,
        RenameApplication,
        ListApplicationUsers,
        ListInvitations,
        ListApplicationEvents,
        InviteUser,
        GrantAccess,
        RevokeAccess,
        CancelInvitation,
        ResendInvitation,
        RenameRealm]
}

@readonly
@http(method: "GET", uri: "/realms/{realm}/admin/users", code: 200)
operation ListRealmUsers {
    input: ListRealmUsersInput
    output: ListRealmUsersOutput
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound]
}

structure ListRealmUsersInput {
    @required
    @httpLabel
    @documentation("Clients emit the canonical lowercase UUID. This does not assert server rejection of uppercase input.")
    realm: String

    @httpQuery("q")
    @documentation("Optional scalar search text; the server trims and lowercases it. Maximum 254 characters before normalization.")
    q: String

    @httpQuery("limit")
    @documentation("Optional scalar decimal integer with one to nine digits; must be positive. Defaults to 20. Values above 100 are accepted and the effective response limit is capped at 100.")
    limit: Integer

    @httpQuery("offset")
    @documentation("Optional scalar decimal integer with one to nine digits; zero is allowed. Defaults to 0.")
    offset: Integer
}

structure ListRealmUsersOutput {
    @required
    users: UserList

    @required
    total: Long

    @required
    limit: Integer

    @required
    offset: Integer

    @httpHeader("x-correlation-id")
    @documentation("Optional correlation identifier returned by the common HTTP dispatch.")
    correlationId: String
}

list UserList {
    member: RealmUser
}

structure RealmUser {
    @required
    id: String

    @required
    email: String

    @required
    active: Boolean

    @required
    @documentation("Timestamp textual no formato ISO_INSTANT; preserve a fração decimal recebida sem arredondamento.")
    created_at: String
}

structure ApiErrorBody {
    @required
    code: String
}

@documentation("HTTP 400 with JSON error.code = invalid_request for invalid list pagination or query parameters. RenameRealm also uses this code for invalid labels, malformed or repeated JSON fields, and invalid names.")
@error("client")
@httpError(400)
structure InvalidRequest {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 401 com JSON error.code = unauthenticated. Em ListRealmUsers, falta uma sessão humana válida no realm. Na gestão delegada, o Bearer de serviço está ausente, inválido, expirado ou revogado, ou o serviço ou o realm não está mais ativo. Em RenameRealm, a sessão master é inválida ou expirou.")
@error("client")
@httpError(401)
structure Unauthenticated {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 403 para recusa de autorização ou de guarda, com código JSON específico da operação. Em ListRealmUsers, a sessão humana é válida, mas a conta não tem mandato de administração no realm. Na gestão delegada, o token de serviço é válido, mas pertence a outra aplicação ou não tem o escopo da operação. Em RenameRealm, error.code é forbidden sem autoridade, request_rejected para falhas da guarda de sessão/Origin/CSRF e reauthentication_required para sessão forte autorizada fora da janela de cinco minutos quando a política está ativa; essa recusa não revela a existência do alvo nem altera nome ou trilha de renomeação.")
@error("client")
@httpError(403)
structure Forbidden {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 404 with JSON error.code = not_found when the realm does not exist or the method/path is not handled. RenameRealm may reveal an absent target only after authorization.")
@error("client")
@httpError(404)
structure NotFound {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@readonly
@http(method: "GET", uri: "/realms/{realm}/management/{application}", code: 200)
operation GetApplication {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
    }
    output: ApplicationDetails
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@idempotent
@http(method: "PATCH", uri: "/realms/{realm}/management/{application}", code: 200)
operation RenameApplication {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @required @httpHeader("Idempotency-Key")
        @documentation("UUID da intenção de escrita. Reutilize somente com a mesma operação e os mesmos argumentos. Antes do replay, a API revalida o token, a geração do realm, a aplicação e o escopo. Depois devolve o resultado guardado, sem conferir de novo o estado do alvo.")
        idempotencyKey: String
        @required name: String
    }
    output: MutationResult
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@readonly
@http(method: "GET", uri: "/realms/{realm}/management/{application}/users", code: 200)
operation ListApplicationUsers {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @httpQuery("limit") limit: Integer
        @httpQuery("offset") offset: Integer
    }
    output: ApplicationUsers
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@readonly
@http(method: "GET", uri: "/realms/{realm}/management/{application}/invitations", code: 200)
operation ListInvitations {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @httpQuery("limit") limit: Integer
        @httpQuery("offset") offset: Integer
    }
    output: Invitations
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@readonly
@http(method: "GET", uri: "/realms/{realm}/management/{application}/events", code: 200)
operation ListApplicationEvents {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @httpQuery("limit") limit: Integer
        @httpQuery("offset") offset: Integer
    }
    output: ApplicationEvents
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@idempotent
@http(method: "POST", uri: "/realms/{realm}/management/{application}/users/{user}/invite", code: 200)
operation InviteUser {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @required @httpLabel user: String
        @required @httpHeader("Idempotency-Key")
        @documentation("UUID da intenção de escrita. Reutilize somente com a mesma operação e os mesmos argumentos. Antes do replay, a API revalida o token, a geração do realm, a aplicação e o escopo. Depois devolve o resultado guardado, sem conferir de novo o estado do alvo.")
        idempotencyKey: String
    }
    output: MutationResult
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@idempotent
@http(method: "POST", uri: "/realms/{realm}/management/{application}/users/{user}/grant", code: 200)
operation GrantAccess {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @required @httpLabel user: String
        @required @httpHeader("Idempotency-Key")
        @documentation("UUID da intenção de escrita. Reutilize somente com a mesma operação e os mesmos argumentos. Antes do replay, a API revalida o token, a geração do realm, a aplicação e o escopo. Depois devolve o resultado guardado, sem conferir de novo o estado do alvo.")
        idempotencyKey: String
    }
    output: MutationResult
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@documentation("Cada revogação nova grava um evento, mesmo quando changed é false, e invalida os convites anteriores desta conta nesta aplicação. O replay com a mesma chave devolve o resultado guardado sem gravar outro evento, portanto preserva convites criados depois da primeira chamada.")
@idempotent
@http(method: "POST", uri: "/realms/{realm}/management/{application}/users/{user}/revoke", code: 200)
operation RevokeAccess {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @required @httpLabel user: String
        @required @httpHeader("Idempotency-Key")
        @documentation("UUID da intenção de escrita. Reutilize somente com a mesma operação e os mesmos argumentos. Antes do replay, a API revalida o token, a geração do realm, a aplicação e o escopo. Depois devolve o resultado guardado, sem conferir de novo o estado do alvo.")
        idempotencyKey: String
    }
    output: MutationResult
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@idempotent
@http(method: "POST", uri: "/realms/{realm}/management/{application}/invitations/{invitation}/cancel", code: 200)
operation CancelInvitation {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @required @httpLabel invitation: String
        @required @httpHeader("Idempotency-Key")
        @documentation("UUID da intenção de escrita. Reutilize somente com a mesma operação e os mesmos argumentos. Antes do replay, a API revalida o token, a geração do realm, a aplicação e o escopo. Depois devolve o resultado guardado, sem conferir de novo o estado do alvo.")
        idempotencyKey: String
    }
    output: MutationResult
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@idempotent
@http(method: "POST", uri: "/realms/{realm}/management/{application}/invitations/{invitation}/resend", code: 200)
operation ResendInvitation {
    input := {
        @required @httpLabel realm: String
        @required @httpLabel application: String
        @required @httpLabel invitation: String
        @required @httpHeader("Idempotency-Key")
        @documentation("UUID da intenção de escrita. Reutilize somente com a mesma operação e os mesmos argumentos. Antes do replay, a API revalida o token, a geração do realm, a aplicação e o escopo. Depois devolve o resultado guardado, sem conferir de novo o estado do alvo.")
        idempotencyKey: String
    }
    output: MutationResult
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Conflict, Unavailable]
}

@documentation("Contrato HTTP RenameRealm. Exige sessão humana forte do titular, com sua credencial atual confirmada dentro da própria sessão, mandato vigente no realm master e acesso exato do titular à tupla registrada do console. O servidor valida sessão, Origin, cookies únicos de sessão e CSRF master, e exatamente um cabeçalho X-CSRF-Token; recusa estrutural da guarda retorna 403 request_rejected. Sessão inválida ou vencida retorna 401 unauthenticated. Acesso isolado, delegado ou de serviço não autoriza. O corpo JSON UTF-8 completo, incluindo espaços e escapes, não pode exceder 2048 bytes; acima do limite retorna 400 invalid_request. O transporte confiável valida destino, TLS e método, configura maxAttempts=1, recusa redirects e não repete automaticamente após resposta perdida. Depois de falha ambígua, o estado deve ser verificado e o operador pode conferir a trilha por ator, alvo, intervalo e correlação somente quando disponível; o resultado pode permanecer inconclusivo e o novo nome não prova autoria. Nome idêntico retorna changed=false sem reescrita, com tentativa auditada e correlação. Erros JSON: 400 invalid_request para IDs, corpo ou nome inválidos; 403 forbidden sem autoridade, independentemente da existência do alvo; 403 reauthentication_required para sessão forte autorizada fora da janela de cinco minutos com a política ativa, também sem revelar existência do alvo; 404 not_found para alvo ausente somente após autorização; 503 unavailable. Não inferir erro conhecido de texto livre.")
@http(method: "POST", uri: "/realms/{masterRealmId}/installation/realms/{targetRealmId}/rename", code: 200)
operation RenameRealm {
    input: RenameRealmInput
    output: RenameRealmOutput
    errors: [InvalidRequest, Unauthenticated, Forbidden, NotFound, Unavailable]
}

@sensitive
string CsrfToken

@length(min: 36, max: 36)
@pattern("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
string RenameMasterRealmId

@length(min: 36, max: 36)
@pattern("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
string RenameTargetRealmId

structure RenameRealmInput {
    @required
    @httpLabel
    @documentation("UUID canônico completo de realm, em minúsculas, validado também pelo servidor. É o realm master que autentica a sessão; não é o identificador de uma instalação.")
    masterRealmId: RenameMasterRealmId

    @required
    @httpLabel
    @documentation("UUID canônico completo do realm de destino, em minúsculas e distinto de masterRealmId no servidor.")
    targetRealmId: RenameTargetRealmId

    @required
    @httpHeader("X-CSRF-Token")
    @documentation("Cabeçalho confidencial obrigatório. O valor é validado junto com o cookie da sessão do realm master e Origin pelo transporte confiável de mesma origem; não registrar nem incluir em URL.")
    csrfToken: CsrfToken

    @required
    @length(min: 1, max: 120)
    @documentation("Corpo JSON UTF-8 completo limitado a 2048 bytes, inclusive espaços e escapes; acima disso retorna 400 invalid_request. Após decodificar, deve haver exatamente um par com chave name (grafia escapada aceita), sem duplicatas inclusive mistas nem pares extras. O valor tem de 1 a 120 escalares Unicode, não bytes, rejeitando branco e controles. O servidor não normaliza silenciosamente o nome; igualdade exata com o nome atual produz changed=false sem reescrita.")
    name: String
}

structure RenameRealmOutput {
    @required
    changed: Boolean

    @httpHeader("x-correlation-id")
    @documentation("Identificador de correlação opcional no cabeçalho HTTP, fora do corpo JSON.")
    correlationId: String
}

list Scopes { member: String }

structure ApplicationDetails {
    @required id: String
    @required name: String
    @required service: String
    @required scopes: Scopes
    @httpHeader("x-correlation-id") correlationId: String
}

structure MutationResult {
    @required changed: Boolean
    invitation: String
    @httpHeader("x-correlation-id") correlationId: String
}

structure ApplicationUser {
    @required id: String
    @required email: String
    @required active: Boolean
}

structure Invitation {
    @required id: String
    @required user: String
    @required status: String
    @required expires: String
}

structure ApplicationEvent {
    @required action: String
    @required
    @documentation("UUID da identidade de serviço autenticada, cli:operator para ação de operador ou legacy:unknown para linha sem autoria registrada. Papéis e logins do banco não são devolvidos.")
    actor: String
    @required occurred: String
    @required correlation: String
    @documentation("Depende de action. Em create e suspend, a identidade de serviço. Em rotate, revoke e issue, a credencial. Em access:grant, access:revoke e invites:create, a conta. Em invites:resend e invites:cancel, o convite substituído ou cancelado. Em app:rename, a aplicação. Linhas antigas podem não trazer o campo.")
    target: String
    @documentation("UUID da identidade de serviço à qual o evento pertence. Em evento de operador, é o serviço sobre o qual ele agiu.")
    service: String
}

@error("client")
@httpError(409)
structure Conflict {
    @required error: ApiErrorBody
    @httpHeader("x-correlation-id") correlationId: String
}

@error("server")
@httpError(503)
structure Unavailable {
    @required error: ApiErrorBody
    @httpHeader("x-correlation-id") correlationId: String
}

list ApplicationUserList { member: ApplicationUser }

structure ApplicationUsers {
    @required items: ApplicationUserList
    @required total: Long
    @required limit: Integer
    @required offset: Integer
    @httpHeader("x-correlation-id") correlationId: String
}

list InvitationList { member: Invitation }

structure Invitations {
    @required items: InvitationList
    @required total: Long
    @required limit: Integer
    @required offset: Integer
    @httpHeader("x-correlation-id") correlationId: String
}

list ApplicationEventList { member: ApplicationEvent }

structure ApplicationEvents {
    @required items: ApplicationEventList
    @required total: Long
    @required limit: Integer
    @required offset: Integer
    @httpHeader("x-correlation-id") correlationId: String
}
