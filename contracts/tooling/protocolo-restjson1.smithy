$version: "2.0"

// Usado só em validate e build, para testar a projeção OpenAPI e o cliente.
// Não muda o contrato-base nem afirma que os erros do servidor seguem restJson1.
namespace poc.idp.contracts

use aws.protocols#restJson1

apply RealmAdminService @restJson1
