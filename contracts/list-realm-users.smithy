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

@documentation("Consulta usuários comuns do realm com paginação por deslocamento.")
service RealmAdminService {
    version: "1.0"
    operations: [ListRealmUsers]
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

@documentation("HTTP 401 with JSON error.code = unauthenticated for a missing or invalid realm session.")
@error("client")
@httpError(401)
structure Unauthenticated {
    @required
    error: ApiErrorBody

    @httpHeader("x-correlation-id")
    correlationId: String
}

@documentation("HTTP 403 with JSON error.code = forbidden when the session user has no administrator mandate in this realm.")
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
