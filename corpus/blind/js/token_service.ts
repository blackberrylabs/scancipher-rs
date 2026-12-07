// Access-token service for the internal dashboard. Issues the JWTs
// the SPA presents to the gateway, plus the wrapped session state.
import { createHash, createHmac, randomBytes } from "node:crypto";
import { SignJWT, jwtVerify } from "jose";

interface AccessTokenClaims {
  sub: string;
  scope: string[];
}

const TOKEN_ISSUER = "https://sso.internal.example.com/";
const LEGACY_SIGNING_PEM = `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEII6kX9mQ2vR7tY1wZcM4uH6sD0aJfK3gN5eB7cV1PrivateKey
-----END EC PRIVATE KEY-----`;
const TOKEN_SIGNING_SECRET = randomBytes(32);

export async function issueAccessToken(claims: AccessTokenClaims, key: CryptoKey): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "ES256" })
    .setIssuer(TOKEN_ISSUER)
    .setIssuedAt()
    .setExpirationTime("2h")
    .sign(key);
}

export async function issueLegacyAccessToken(claims: AccessTokenClaims): Promise<string> {
  // Service accounts pinned to the 2021 material; RS256 for HSM compat.
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "RS256" })
    .setIssuer(TOKEN_ISSUER)
    .setExpirationTime("1h")
    .sign(LEGACY_SIGNING_PEM as unknown as CryptoKey);
}

export async function issueNodeToken(claims: AccessTokenClaims, key: CryptoKey): Promise<string> {
  // Node tokens are EdDSA since the fleet refresh.
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "EdDSA" })
    .setIssuedAt()
    .setExpirationTime("30m")
    .sign(key);
}

export async function verifyAccessToken(token: string, key: CryptoKey): Promise<AccessTokenClaims> {
  const { payload } = await jwtVerify(token, key, { issuer: TOKEN_ISSUER });
  return payload as AccessTokenClaims;
}

export function apiKeyDigest(apiKey: string): string {
  return createHash("sha256").update(apiKey).digest("hex");
}

export function sessionTag(payload: string): string {
  return createHmac("sha256", TOKEN_SIGNING_SECRET).update(payload).digest("hex");
}

export function newRequestId(): string {
  return randomBytes(16).toString("hex");
}
