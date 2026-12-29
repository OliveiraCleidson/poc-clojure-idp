import { errors, jwtVerify, type JWTVerifyGetKey } from "jose";

export type Policy = {
  issuer: string; audience: string; scope: string; keys: JWTVerifyGetKey;
  active?: (token: string) => Promise<boolean>;
};

export async function authorize(authorization: string, policy: Policy) {
  const token = /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(authorization)?.[1];
  if (!token || token.length > 16384) return { status: 401 };
  try {
    const { payload } = await jwtVerify(token, policy.keys, {
      algorithms: ["RS256"], issuer: policy.issuer, audience: policy.audience, typ: "at+jwt",
      maxTokenAge: 300, requiredClaims: ["sub", "iat", "exp", "client_id", "jti", "scope"],
    });
    if (payload.aud !== policy.audience || typeof payload.sub !== "string" || !payload.sub ||
        typeof payload.scope !== "string" || !payload.exp || !payload.iat || payload.exp - payload.iat > 300)
      return { status: 401 };
    if (policy.active && !(await policy.active(token))) return { status: 401 };
    if (payload.exp <= Date.now() / 1000) return { status: 401 };
    if (!payload.scope.split(" ").includes(policy.scope)) return { status: 403 };
    return { status: 200, sub: payload.sub };
  } catch (error) {
    if (error instanceof errors.JOSEError && !(error instanceof errors.JWKSTimeout) &&
        !(error instanceof errors.JWKSInvalid) && error.code !== "ERR_JOSE_GENERIC")
      return { status: 401 };
    return { status: 503 };
  }
}
