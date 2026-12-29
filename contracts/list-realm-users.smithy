$version: "2"
namespace poc.idp.contracts

use smithy.api#documentation
use smithy.api#error
use smithy.api#http
use smithy.api#httpError
use smithy.api#httpHeader
use smithy.api#httpLabel
use smithy.api#httpQuery
use smithy.api#required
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
        ResendInvitation]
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

@documentation("HTTP 400 with JSON error.code = invalid_request for invalid list pagination or query parameters.")
@error("client")
@httpError(400)
structure InvalidRequest {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 401 com JSON error.code = unauthenticated. Em ListRealmUsers, falta uma sessão humana válida no realm. Na gestão delegada, o Bearer de serviço está ausente, inválido, expirado ou revogado, ou o serviço ou o realm não está mais ativo.")
@error("client")
@httpError(401)
structure Unauthenticated {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 403 com JSON error.code = forbidden. Em ListRealmUsers, a sessão humana é válida, mas a conta não tem mandato de administração no realm. Na gestão delegada, o token de serviço é válido, mas pertence a outra aplicação ou não tem o escopo da operação.")
@error("client")
@httpError(403)
structure Forbidden {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 404 with JSON error.code = not_found when the realm does not exist or the method/path is not handled.")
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
