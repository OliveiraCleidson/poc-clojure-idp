# Geração do OpenAPI e da SDK TypeScript

Gera, compila, empacota e importa localmente o cliente de `contracts/list-realm-users.smithy`. Nenhum comando aqui chama o IdP.

## Requisitos

- Java 21 (`JAVA_HOME`).
- Maven 3.10.0 (`MAVEN_HOME`, pasta que contém `bin/` e `lib/`). Só para resolver o classpath.
- Node 20 ou mais novo com npm (`NODE_HOME`, pasta que contém `bin/node` e `lib/node_modules/npm`). Validado com Node 24.22.0 e npm 11.19.1.

Rode os comandos na raiz do projeto. O caminho não pode ter espaços.

## Uso

Cada `<nome>` serve uma vez; troque os nomes a cada repetição.

```sh
# Uma vez por cache, com rede:
bash contracts/tooling/gerar.sh resolve r1     # só Maven Central
bash contracts/tooling/pacote.sh baixar d1     # só registry.npmjs.org

# Offline:
bash contracts/tooling/gerar.sh validate r1
bash contracts/tooling/gerar.sh build r1 g1
bash contracts/tooling/pacote.sh compilar g1 n1
bash contracts/tooling/gerar.sh diff r1 <anterior.smithy>
```

| Saída | Caminho em `.local/generated/` |
| --- | --- |
| OpenAPI | `smithy/g1/build/source/openapi/RealmAdminService.openapi.json` |
| Cliente gerado (não editar) | `smithy/g1/build/source/typescript-codegen/` |
| Pacote `@poc-idp/admin-client` | `npm/n1/poc-idp-admin-client-0.0.0.tgz` |

## O que `compilar` confere

1. Os pacotes dos lockfiles vêm de `registry.npmjs.org` com `sha512`, sem scripts de instalação em execução.
2. `npm/build/package.json` tem as mesmas dependências do `package.json` gerado.
3. `tsc` nas configurações `es`, `cjs` e `types` (com verificação de tipos) sobre uma cópia do gerado.
4. `npm pack --ignore-scripts`.
5. Instalação do tarball em pasta que não enxerga o `node_modules` do build, checagem de tipos do consumidor, `require` e `import`.

Os scripts `build` e `prepack` do pacote gerado chamam `yarn`; por isso o comando invoca o `tsc` diretamente.

## Lockfiles

`npm/build/` e `npm/consumidor/` são insumos versionados. O lock do consumidor **não** guarda o hash do tarball local, que muda junto com o modelo; os pacotes do registro continuam presos por `sha512`. O comando imprime o SHA-256 do tarball.

Se o gerador passar a pedir outras dependências, `compilar` reprova. Então:

1. Ajuste `npm/build/package.json`.
2. Numa pasta vazia, com `HOME`, cache e `npmrc` privados, copie esse arquivo e rode `npm install --package-lock-only --ignore-scripts --no-audit --no-fund`; traga o `package-lock.json`.
3. Faça o mesmo para o consumidor, com o tarball novo ao lado, e remova o campo `integrity` de `node_modules/@poc-idp/admin-client`.
4. Revise o diff dos locks antes de usar.

## Limites

- A compilação e a importação verificam o pacote local. O ensaio HTTP separado, descrito em [`../prova-http/README.md`](../prova-http/README.md), observa sessão, erros e paginação contra o servidor. Para o comando único de aptidão do contrato, consulte [`../../docs/aptidao-clojure.md`](../../docs/aptidao-clojure.md).
- O cliente não envia sessão nem tem destino padrão: informe `endpoint` e injete o cookie só no destino autorizado.
- O pacote não oferece suporte a TypeScript anterior a 4.5: `build:types:downlevel` não é executado.
- Entre checkouts em caminhos diferentes, a ordem das linhas de `build/source/sources/manifest` pode mudar. Compare esse arquivo ordenado.
