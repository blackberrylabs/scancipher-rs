// Token issuance for the telemetry gateway: jose for the SPAs,
// jsonwebtoken for the legacy CLI.
import { SignJWT, jwtVerify } from "jose";
import jwt from "jsonwebtoken";

export async function issueNodeToken(claims: object, key: CryptoKey): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "EdDSA" })
    .setIssuedAt()
    .setExpirationTime("30m")
    .sign(key);
}

export async function issueMobileToken(claims: object, key: CryptoKey): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "ES256" })
    .setExpirationTime("2h")
    .sign(key);
}

export async function issueLegacyAdminToken(claims: object, key: CryptoKey): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "RS256" })
    .setExpirationTime("1h")
    .sign(key);
}

export async function issuePartnerToken(claims: object, key: CryptoKey): Promise<string> {
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "PS512" })
    .setExpirationTime("1h")
    .sign(key);
}

export async function verifyRsaToken(token: string, key: CryptoKey): Promise<unknown> {
  const { payload } = await jwtVerify(token, key, { algorithms: ["RS256"] });
  return payload;
}

export function issueCliToken(claims: object, privateKey: string): string {
  return jwt.sign(claims, privateKey, { algorithm: "ES384" });
}

export async function issueSessionToken(claims: object, key: CryptoKey): Promise<string> {
  // Sessions stayed on HMAC: symmetric, no quantum exposure.
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: "HS256" })
    .setExpirationTime("15m")
    .sign(key);
}

export async function verifySessionToken(token: string, key: CryptoKey): Promise<unknown> {
  const { payload } = await jwtVerify(token, key, { algorithms: ["HS256"] });
  return payload;
}
